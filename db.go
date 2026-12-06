// SPDX-License-Identifier: Apache-2.0

package main

// db.go : 의심 건 이력을 MySQL 에 (database 이름 = [db] name).
//
// main 루프는 DB 를 기다리지 않음 : 열림 / 닫힘 건을 복사해 채널로 넘기고 (가득 차면 버리고 "다시 맞추기" 표시),
// 쓰는 goroutine 하나가 dbBatch 줄 또는 1 초마다 묶어서 upsert (id = 건 번호).
// 다시 맞추기 (시작 때, 버린 것 / 쓰기 실패가 있은 뒤 5 분 안) = 지금 열린 건 전체 upsert
//   + DB 에는 열려 있는데 지금 없는 건 (그사이 닫힌 것) 을 닫음 (end_why = lost).
// 한 번 닫힌 행은 다시 열리지 않음 (건 번호는 한 번만 씀). 감시 대역 밖 닫힌 건은 keep (기본 90 일) 뒤 지움.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	dbQueue   = 100000          // 채널 크기 (평소 초당 몇 건, 스냅숏 정리 때 몇 만 건)
	dbBatch   = 500             // 한 INSERT 의 줄 수
	dbFlush   = time.Second     // 모인 것을 쓰는 간격
	dbTimeout = 2 * time.Minute // 한 번의 쓰기 / 맞추기 상한
)

// dbSchema : 표 (없으면 만듦). 시각은 UTC (BMP 시각 그대로)
const dbSchema = `CREATE TABLE IF NOT EXISTS event (
  id           BIGINT UNSIGNED  NOT NULL PRIMARY KEY,
  prefix       VARCHAR(49)      NOT NULL,
  plen         TINYINT UNSIGNED NOT NULL,
  family       TINYINT UNSIGNED NOT NULL,
  router       VARCHAR(45)      NOT NULL,
  router_name  VARCHAR(64)      NOT NULL DEFAULT '',
  peer         VARCHAR(45)      NOT NULL,
  peer_as      INT UNSIGNED     NOT NULL,
  origin       INT UNSIGNED     NOT NULL,
  path         TEXT             NOT NULL,
  score        SMALLINT         NOT NULL,
  level        VARCHAR(4)       NOT NULL,
  watch        TINYINT(1)       NOT NULL,
  white        TINYINT(1)       NOT NULL,
  watch_prefix VARCHAR(49)      NOT NULL DEFAULT '',
  watch_as     INT UNSIGNED     NOT NULL DEFAULT 0,
  watch_descr  VARCHAR(255)     NOT NULL DEFAULT '',
  watch_category TINYINT UNSIGNED NOT NULL DEFAULT 0,
  reasons      TEXT             NOT NULL,
  time_first   DATETIME(6)      NOT NULL,
  time_last    DATETIME(6)      NOT NULL,
  time_end     DATETIME(6)      NULL,
  end_why      VARCHAR(16)      NOT NULL DEFAULT '',
  episode      BIGINT UNSIGNED  NOT NULL DEFAULT 0,
  KEY k_end (time_end),
  KEY k_watch (watch, watch_category, family, time_end),
  KEY k_prefix (prefix),
  KEY k_origin (origin),
  KEY k_first (time_first)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// dbCols : INSERT 칸 (dbArgs 와 같은 순서)
var dbCols = []string{"id", "prefix", "plen", "family", "router", "router_name", "peer", "peer_as", "origin", "path", "score", "level",
	"watch", "white", "watch_prefix", "watch_as", "watch_descr", "watch_category", "reasons", "time_first", "time_last", "time_end", "end_why", "episode"}

// dbUpsert : 이미 있으면 고침. 닫힌 행은 닫힌 채로 (end_why 를 time_end 보다 먼저 : MySQL 은 왼쪽부터 새 값으로 계산)
const dbUpsert = ` AS n ON DUPLICATE KEY UPDATE router_name = n.router_name, peer_as = n.peer_as, path = n.path, score = n.score, level = n.level,
 watch = n.watch, white = n.white, watch_prefix = n.watch_prefix, watch_as = n.watch_as, watch_descr = n.watch_descr, watch_category = n.watch_category,
 reasons = n.reasons, time_last = GREATEST(event.time_last, n.time_last),
 end_why = IF(event.time_end IS NULL, n.end_why, event.end_why), time_end = IFNULL(event.time_end, n.time_end)`

// dbRow : 채널로 넘기는 건 하나 (복사본 + 라우터 이름)
type dbRow struct {
	e      Event
	router string
}

// dbSyncReq : 다시 맞추기 (열린 건 전체 + 그때의 다음 건 번호 : 이 번호부터는 맞추기 뒤에 열린 것)
type dbSyncReq struct {
	rows   []dbRow
	nextID uint64
}

// dbStat : 쓰기 셈 (API / 화면)
type dbStat struct {
	OK    time.Time `json:"db_ok"`            // 마지막 성공
	Err   string    `json:"db_err,omitempty"` // 마지막 실패 (성공하면 지움)
	Rows  int64     `json:"db_rows"`          // 쓴 줄
	Drop  int64     `json:"db_drop"`          // 채널이 차서 / 쓰기 실패로 버린 줄
	Lost  int64     `json:"db_lost"`          // 맞추기에서 lost 로 닫은 줄
	Syncs int64     `json:"db_syncs"`
	Queue int       `json:"db_queue"`
}

type dbWriter struct {
	db       *sql.DB
	keep     time.Duration
	ch       chan dbRow
	syncCh   chan dbSyncReq
	stop     chan struct{}
	done     chan struct{}
	needSync atomic.Bool
	flushCh  chan chan struct{} // 판 올리기 : 채널을 비우고 다 쓰면 닫아 줌
	mu       sync.Mutex
	st       dbStat
}

// dbRenames : 칸 이름 바꾸기 (표, 옛 이름, 새 이름). 시작 때 옛 이름이 있으면 바꿈 (MySQL 8 RENAME COLUMN = 자료는 그대로)
// 11-25 : 감시 대역 level -> category (구분 : 회사 / 망 ..). 점수 등급 level (high / mid / low) 은 그대로
var dbRenames = [][3]string{
	{"event", "watch_level", "watch_category"},
	{"watch_list", "level", "category"},
	{"watch_log", "level", "category"},
	{"notify_log", "level", "category"},
}

// renameColumns : 있는 표의 옛 칸만 바꿈 (없는 표 / 이미 바꾼 칸은 그대로)
func renameColumns(ctx context.Context, db *sql.DB, table string) error {
	for _, r := range dbRenames {
		if r[0] != table {
			continue
		}
		var n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
			r[0], r[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE "+r[0]+" RENAME COLUMN "+r[1]+" TO "+r[2]); err != nil {
			return err
		}
		log.Printf("DB : %s.%s -> %s", r[0], r[1], r[2])
	}
	return nil
}

// dbAdds : 있는 표에 더할 칸 (표, 칸, 정의). 11-27 episode = 발생 번호 (옛 줄 = 0, 고치지 않음).
// 11-30 incident score / reasons = 이력 화면에서 넣은 줄의 점수 / 의심 근거 (nms 에서 옮긴 줄 = 0 / NULL)
var dbAdds = [][3]string{
	{"event", "episode", "BIGINT UNSIGNED NOT NULL DEFAULT 0"},
	{"incident", "score", "SMALLINT NOT NULL DEFAULT 0"},
	{"incident", "reasons", "TEXT NULL"},
}

// addColumns : 있는 표에 없는 칸만 더함 (없는 표는 dbSchema 가 만듦. MySQL 8 의 기본값 있는 칸 더하기 = INSTANT, 자료는 그대로)
func addColumns(ctx context.Context, db *sql.DB) error {
	for _, a := range dbAdds {
		var tables, n int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", a[0]).Scan(&tables); err != nil {
			return err
		}
		if tables == 0 {
			continue
		}
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?",
			a[0], a[1]).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE "+a[0]+" ADD COLUMN "+a[1]+" "+a[2]); err != nil {
			return err
		}
		log.Printf("DB : added %s.%s", a[0], a[1])
	}
	return nil
}

// openDB : 접속 + 표 만들기. 비밀번호는 파일 (권한 600)
func openDB(c DBConfig) (*sql.DB, error) {
	pw, err := readPassFile(c.PassFile)
	if err != nil {
		return nil, err
	}
	addr := c.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "3306")
	}
	mc := mysql.NewConfig()
	mc.User, mc.Passwd, mc.Net, mc.Addr, mc.DBName = c.User, pw, "tcp", addr, c.Name
	mc.ParseTime, mc.Loc = true, time.UTC
	mc.Timeout, mc.ReadTimeout, mc.WriteTimeout = 5*time.Second, time.Minute, time.Minute
	mc.Params = map[string]string{"time_zone": "'+00:00'"}
	db, err := sql.Open("mysql", mc.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxLifetime(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := renameColumns(ctx, db, "event"); err != nil {
		db.Close()
		return nil, err
	}
	if err := addColumns(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, dbSchema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func newDBWriter(db *sql.DB, keep time.Duration) *dbWriter {
	return &dbWriter{db: db, keep: keep, ch: make(chan dbRow, dbQueue), syncCh: make(chan dbSyncReq, 1),
		stop: make(chan struct{}), done: make(chan struct{}), flushCh: make(chan chan struct{})}
}

// maxID : DB 의 가장 큰 건 번호 (events.json 을 잃어도 번호가 겹치지 않게)
func (w *dbWriter) maxID() (uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var n uint64
	err := w.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM event").Scan(&n)
	return n, err
}

// Stat : 셈 복사
func (w *dbWriter) Stat() dbStat {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.st
	s.Queue = len(w.ch)
	return s
}

// add : 건 하나 (main 루프, 잠금 안). 막히지 않음
func (w *dbWriter) add(r dbRow) {
	select {
	case w.ch <- r:
	default:
		w.lose(1)
	}
}

// lose : 버림 -> 다음 5 분 틱에 다시 맞춤
func (w *dbWriter) lose(n int) {
	w.mu.Lock()
	w.st.Drop += int64(n)
	w.mu.Unlock()
	w.needSync.Store(true)
}

// requestSync : 다시 맞추기 요청 (main 루프). 이미 하나 기다리면 다음에
func (w *dbWriter) requestSync(req dbSyncReq) {
	select {
	case w.syncCh <- req:
	default:
		w.needSync.Store(true)
	}
}

// run : 쓰는 goroutine
func (w *dbWriter) run() {
	defer close(w.done)
	tick, expire := time.NewTicker(dbFlush), time.NewTicker(time.Hour)
	defer tick.Stop()
	defer expire.Stop()
	var batch []dbRow
	flush := func() {
		if len(batch) > 0 {
			w.write(batch)
			batch = batch[:0]
		}
	}
	for {
		select {
		case r := <-w.ch:
			batch = append(batch, r)
			if len(batch) >= dbBatch {
				flush()
			}
		case req := <-w.syncCh:
			flush()
			w.sync(req)
		case <-tick.C:
			flush()
		case reply := <-w.flushCh: // 판 올리기 : 지금 채널에 있는 것까지 씀
			for n := len(w.ch); n > 0; n-- {
				batch = append(batch, <-w.ch)
				if len(batch) >= dbBatch {
					flush()
				}
			}
			flush()
			close(reply)
		case <-expire.C:
			w.expire()
		case <-w.stop: // 남은 것까지 쓰고 끝
			for {
				select {
				case r := <-w.ch:
					batch = append(batch, r)
					if len(batch) >= dbBatch {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

// write : 묶음 upsert (dbBatch 줄씩). 실패하면 그 줄은 버리고 다시 맞추기
func (w *dbWriter) write(rows []dbRow) {
	for i := 0; i < len(rows); i += dbBatch {
		part := rows[i:min(len(rows), i+dbBatch)]
		if err := w.upsert(part); err != nil {
			w.fail(err)
			w.lose(len(part))
			continue
		}
		w.mu.Lock()
		w.st.Rows += int64(len(part))
		w.st.OK, w.st.Err = time.Now(), ""
		w.mu.Unlock()
	}
}

func (w *dbWriter) fail(err error) {
	w.mu.Lock()
	first := w.st.Err == ""
	w.st.Err = err.Error()
	w.mu.Unlock()
	if first { // 같은 장애로 1 초마다 남기지 않게
		log.Printf("DB : %v", err)
	}
}

func (w *dbWriter) upsert(rows []dbRow) error {
	var b strings.Builder
	b.WriteString("INSERT INTO event (" + strings.Join(dbCols, ", ") + ") VALUES ")
	ph := "(" + strings.TrimSuffix(strings.Repeat("?, ", len(dbCols)), ", ") + ")"
	args := make([]any, 0, len(rows)*len(dbCols))
	for i, r := range rows {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(ph)
		args = append(args, dbArgs(r)...)
	}
	b.WriteString(dbUpsert)
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	_, err := w.db.ExecContext(ctx, b.String(), args...)
	return err
}

// dbArgs : 건 -> 칸 값 (dbCols 순서)
func dbArgs(r dbRow) []any {
	e := &r.e
	fam := 4
	if e.Prefix.Addr().Is6() {
		fam = 6
	}
	first, _ := bmpToTime(e.First)
	last, ok := bmpToTime(e.Last)
	if !ok {
		last = first
	}
	var end any // NULL = 열림
	if e.EndWhy != "" {
		t, ok := bmpToTime(e.End)
		if !ok {
			t = time.Now().UTC()
		}
		end = t
	}
	wp := ""
	if e.WatchPrefix.IsValid() {
		wp = e.WatchPrefix.String()
	}
	return []any{e.ID, e.Prefix.String(), e.Prefix.Bits(), fam, e.Router.String(), cut(r.router, 64), e.Peer.String(), e.PeerAS, e.Origin,
		strings.TrimSpace(e.Path), e.Score, e.Level, e.Watch, e.White, wp, e.WatchAS, cut(e.WatchDescr, 255), e.WatchCategory,
		strings.Join(e.Reasons, "\n"), first, last, end, e.EndWhy, e.Episode}
}

// bmpToTime : BMP 시각 글 (UTC) -> 시각. 못 읽으면 (지금, false)
func bmpToTime(s string) (time.Time, bool) {
	t, err := time.Parse(bmpTime, s)
	if err != nil {
		return time.Now().UTC(), false
	}
	return t, true
}

// cut : 글자 수 상한 (utf-8 글자 단위)
func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// sync : 다시 맞추기 = 열린 건 전체 upsert + DB 에만 열린 건 (번호 < nextID) 을 lost 로 닫음
func (w *dbWriter) sync(req dbSyncReq) {
	t0 := time.Now()
	w.write(req.rows)
	open := make(map[uint64]bool, len(req.rows))
	for _, r := range req.rows {
		open[r.e.ID] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	rs, err := w.db.QueryContext(ctx, "SELECT id FROM event WHERE time_end IS NULL AND id < ?", req.nextID)
	if err != nil {
		w.fail(err)
		w.needSync.Store(true)
		return
	}
	var gone []any
	for rs.Next() {
		var id uint64
		if rs.Scan(&id) == nil && !open[id] {
			gone = append(gone, id)
		}
	}
	rs.Close()
	for i := 0; i < len(gone); i += 1000 {
		part := gone[i:min(len(gone), i+1000)]
		q := "UPDATE event SET end_why = 'lost', time_end = UTC_TIMESTAMP(6) WHERE time_end IS NULL AND id IN (" +
			strings.TrimSuffix(strings.Repeat("?,", len(part)), ",") + ")"
		if _, err := w.db.ExecContext(ctx, q, part...); err != nil {
			w.fail(err)
			w.needSync.Store(true)
			return
		}
	}
	w.mu.Lock()
	w.st.Lost += int64(len(gone))
	w.st.Syncs++
	w.mu.Unlock()
	log.Printf("DB : reconciled open cases %d, closed as lost %d, %v", len(req.rows), len(gone), time.Since(t0).Round(time.Millisecond))
}

// expire : 감시 대역 밖 닫힌 건 중 keep 지난 것을 지움 (5000 줄씩)
func (w *dbWriter) expire() {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	before := time.Now().UTC().Add(-w.keep)
	total := int64(0)
	for {
		res, err := w.db.ExecContext(ctx, "DELETE FROM event WHERE watch = 0 AND time_end IS NOT NULL AND time_end < ? LIMIT 5000", before)
		if err != nil {
			w.fail(err)
			return
		}
		n, _ := res.RowsAffected()
		total += n
		if n < 5000 {
			break
		}
	}
	if total > 0 {
		log.Printf("DB : deleted %[2]d closed out-of-watch rows older than %[1]v", w.keep, total)
	}
}

// flushWait : 채널에 있는 것까지 다 씀 (판 올리기, main 루프 = 그동안 새 줄이 안 들어옴). false = 시간 넘음
func (w *dbWriter) flushWait(limit time.Duration) bool {
	reply := make(chan struct{})
	select {
	case w.flushCh <- reply:
	case <-time.After(limit):
		return false
	}
	select {
	case <-reply:
		return true
	case <-time.After(limit):
		return false
	}
}

// close : 남은 것을 쓰고 끝 (상한 30 초)
func (w *dbWriter) close() {
	close(w.stop)
	select {
	case <-w.done:
	case <-time.After(30 * time.Second):
		log.Printf("DB : could not write the remaining %d rows at shutdown", len(w.ch))
	}
	w.db.Close()
}

// ---- daemon 쪽 ----

// dbRowOf : 건 복사 (잠금 안). 근거 목록은 main 이 다시 쓰므로 복사
func (d *daemon) dbRowOf(e *Event) dbRow {
	r := dbRow{e: *e, router: d.routerName(e.Router)}
	r.e.Reasons = slices.Clone(e.Reasons)
	return r
}

// dbAdd : onOpen / onClose 에서
func (d *daemon) dbAdd(e *Event) {
	if d.dbw() != nil {
		d.dbw().add(d.dbRowOf(e))
	}
}

// dbSync : 열린 건 전체로 다시 맞추기 요청 (main 루프)
func (d *daemon) dbSync() {
	if d.dbw() == nil {
		return
	}
	d.mu.Lock()
	rows := make([]dbRow, 0, d.es.Len())
	for _, e := range d.es.open {
		rows = append(rows, d.dbRowOf(e))
	}
	next := d.es.nextID
	d.mu.Unlock()
	d.dbw().requestSync(dbSyncReq{rows, next})
}

// dbw : 의심 건 이력 DB (nil = 안 씀). 웹 goroutine 도 부름 (다시 접속되면 main 이 넣으므로 atomic)
func (d *daemon) dbw() *dbWriter { return d.dbp.Load() }

// startDB : 설정에 [db] host 가 있으면 접속 (실패해도 감시는 계속 : DB 없이 돌고, main 이 1 분마다 다시 접속)
func (d *daemon) startDB() {
	if d.cfg.DB.Host == "" {
		return
	}
	db, err := openDB(d.cfg.DB)
	if err != nil {
		log.Printf("DB : connect failed, continuing without DB (retry every minute) : %v", err)
		d.st.DBErr = err.Error()
		d.dbRetry = true
		return
	}
	d.useDB(db)
}

// dbOpenResult : 다시 접속 goroutine 의 결과
type dbOpenResult struct {
	db  *sql.DB
	err error
}

// retryDB : 시작 때 접속 실패였으면 goroutine 으로 다시 접속 (main, statT 마다)
func (d *daemon) retryDB(ch chan dbOpenResult) {
	if !d.dbRetry || d.dbBusy {
		return
	}
	d.dbBusy = true
	go func() {
		db, err := openDB(d.cfg.DB)
		ch <- dbOpenResult{db, err}
	}()
}

// applyDB : 다시 접속 결과 (main). 붙으면 writer 를 올리고 열린 건 / 감시 목록을 DB 와 맞춤
func (d *daemon) applyDB(r dbOpenResult) {
	d.dbBusy = false
	if r.err != nil {
		d.mu.Lock()
		changed := d.st.DBErr != r.err.Error()
		d.st.DBErr = r.err.Error()
		d.mu.Unlock()
		if changed { // 같은 오류는 한 번만 기록
			log.Printf("DB : reconnect failed : %v", r.err)
		}
		return
	}
	d.dbRetry = false
	d.mu.Lock()
	d.st.DBErr = ""
	d.mu.Unlock()
	d.useDB(r.db)
	d.startWatchDB()
}

// useDB : 접속된 DB 로 writer 를 올림 (건 번호를 DB 보다 크게, 열린 건 전체 맞추기)
func (d *daemon) useDB(db *sql.DB) {
	w := newDBWriter(db, d.cfg.DB.Keep)
	if n, err := w.maxID(); err != nil {
		log.Printf("DB : could not read the largest ID : %v", err)
	} else {
		d.mu.Lock()
		if n >= d.es.nextID {
			log.Printf("DB : case ID raised from %d to %d (DB has a larger ID)", d.es.nextID, n+1)
			d.es.nextID = n + 1
		}
		d.mu.Unlock()
	}
	d.dbp.Store(w)
	go w.run()
	d.dbSync()
	log.Printf("DB : writing to %s", dbString(d.cfg.DB))
}

func dbString(c DBConfig) string { return fmt.Sprintf("%s@%s/%s", c.User, c.Host, c.Name) }
