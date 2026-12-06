// SPDX-License-Identifier: Apache-2.0

package main

// watchdb.go : 감시 목록 (등록 대역 reg / 예외 white) 을 DB 에 (DB 를 쓸 때. 안 쓰면 [watch] file 그대로).
//   표 watch_list (kind = reg / white, category = 구분 회사 / 망 ..) 가 비어 있으면 [watch] file 을 그 순서 그대로 넣음 (한 번). 그 뒤로는 DB 가 원본 (파일은 안 봄).
//   순서 = id (같은 prefix 면 앞 id 가 이김 = 파일 앞 줄과 같은 규칙). 1 분마다 + 화면에서 바꾼 뒤 바로 다시 읽음.
//   바꾼 기록 = watch_log (언제, 누가 = 화면 주소, 무엇을). watch_list.who = 등록 근거 (화면에 "근거" 칸, 11-25) :
//     "화면 <주소>" / "일괄 <날짜>" (-import-watch) / "처음 파일" / 국내 = "BGP <날짜>" (그날 BGP 의 origin) · "KISA <할당일>" / "nms"
//   DB 목록을 읽을 때마다 사본 = state/watch_db.tsv (감시 목록 파일 꼴). 시작 / -t / 판 올리기 확인은 이 사본을 먼저 씀
//   (DB 에 못 붙어도 최신 목록으로 돎, [watch] file 은 DB 표가 비었을 때 처음 넣는 데만 = 11-25)

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const watchSchema = `CREATE TABLE IF NOT EXISTS watch_list (
  id       INT UNSIGNED     NOT NULL AUTO_INCREMENT PRIMARY KEY,
  kind     VARCHAR(5)       NOT NULL,
  prefix   VARCHAR(49)      NOT NULL,
  family   TINYINT UNSIGNED NOT NULL,
  plen     TINYINT UNSIGNED NOT NULL,
  asn      INT UNSIGNED     NOT NULL,
  category TINYINT UNSIGNED NOT NULL,
  descr    VARCHAR(255)     NOT NULL DEFAULT '',
  time_reg DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
  who      VARCHAR(64)      NOT NULL DEFAULT '',
  UNIQUE KEY u_item (kind, prefix, asn, category),
  KEY k_asn (asn)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

const watchLogSchema = `CREATE TABLE IF NOT EXISTS watch_log (
  id     BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
  time   DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
  action VARCHAR(8)       NOT NULL,
  kind   VARCHAR(5)       NOT NULL,
  prefix VARCHAR(49)      NOT NULL,
  asn    INT UNSIGNED     NOT NULL,
  category TINYINT UNSIGNED NOT NULL,
  descr  VARCHAR(255)     NOT NULL DEFAULT '',
  who    VARCHAR(64)      NOT NULL DEFAULT '',
  KEY k_time (time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// watchResult : 다시 읽기 goroutine -> main
type watchResult struct {
	w    *Watch
	sum  uint64 // 내용 요약 (같으면 바꾸지 않음)
	err  error
	seed int // 파일에서 넣은 줄 수 (처음 한 번)
}

// initWatchDB : 표 만들기 + 비어 있으면 파일에서 넣기
func initWatchDB(db *sql.DB, file string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	for _, t := range []string{"watch_list", "watch_log", "notify_log"} {
		if err := renameColumns(ctx, db, t); err != nil {
			return 0, err
		}
	}
	for _, s := range []string{watchSchema, watchLogSchema, notifyLogSchema, incidentSchema} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return 0, err
		}
	}
	if err := addColumns(ctx, db); err != nil { // incident 를 여기서 처음 만들었으면 할 것 없음
		return 0, err
	}
	if n, err := incidentFill(ctx, db); err != nil {
		return 0, err
	} else if n > 0 {
		logf("real hijack history : filled %d lines that had no basis from event", n)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM watch_list").Scan(&n); err != nil || n > 0 {
		return 0, err
	}
	items, err := readWatchFile(file)
	if err != nil {
		return 0, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO watch_list (kind, prefix, family, plen, asn, category, descr, who) VALUES (?, ?, ?, ?, ?, ?, ?, 'initial file')",
			it.kind, it.e.Prefix.String(), family(it.e.Prefix), it.e.Prefix.Bits(), it.e.AS, it.e.Category, cut(it.e.Descr, 255)); err != nil {
			return 0, err
		}
	}
	return len(items), tx.Commit()
}

type watchItem struct {
	kind string
	e    WatchEntry
}

// readWatchFile : 파일 줄 순서 그대로
func readWatchFile(path string) ([]watchItem, error) {
	var items []watchItem
	var perr error
	n := 0
	err := eachLine(path, func(line string) {
		n++
		if perr != nil || line == "" || line[0] == '#' {
			return
		}
		kind, e, err := parseWatchLine(line, n)
		if err != nil {
			perr = fmt.Errorf("%s:%d : %v", path, n, err)
			return
		}
		items = append(items, watchItem{kind, e})
	})
	if err == nil {
		err = perr
	}
	return items, err
}

func family(p netip.Prefix) int {
	if p.Addr().Is6() {
		return 6
	}
	return 4
}

// loadWatchDB : 표 -> 감시 목록 (Line = id). 틀린 줄이 있으면 오류 (직전 목록 그대로)
func loadWatchDB(db *sql.DB) (*Watch, uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	rs, err := db.QueryContext(ctx, "SELECT id, kind, prefix, asn, category, descr FROM watch_list ORDER BY id")
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	w := &Watch{}
	h := fnv.New64a()
	for rs.Next() {
		var id, as uint32
		var cat int
		var kind, pfx, descr string
		if err := rs.Scan(&id, &kind, &pfx, &as, &cat, &descr); err != nil {
			return nil, 0, err
		}
		fmt.Fprintf(h, "%d|%s|%s|%d|%d|%s\n", id, kind, pfx, as, cat, descr)
		p, err := netip.ParsePrefix(pfx)
		if err != nil {
			return nil, 0, fmt.Errorf("watch_list id %d : %v", id, err)
		}
		if w.reg.Len()+w.white.Len() >= maxWatch {
			return nil, 0, fmt.Errorf("watch_list %d lines skipped", maxWatch)
		}
		e := WatchEntry{Prefix: p.Masked(), AS: as, Category: cat, Descr: descr, Line: int(id)}
		switch kind {
		case "reg":
			w.reg.Add(e.Prefix, e)
		case "white":
			w.white.Add(e.Prefix, e)
		default:
			return nil, 0, fmt.Errorf("watch_list id %d : kind %q", id, kind)
		}
	}
	return w, h.Sum64(), rs.Err()
}

// watchCopyName : DB 목록 사본 (state 폴더)
const watchCopyName = "watch_db.tsv"

// initialWatch : 시작할 때 쓸 목록. DB 를 쓰면 DB 사본 (state/watch_db.tsv, 없으면 [watch] file), 아니면 [watch] file
func initialWatch(cfg *Config) (*Watch, string, error) {
	path := cfg.WatchFile
	if cfg.DB.Host != "" {
		if c := filepath.Join(cfg.StateDir, watchCopyName); fileExists(c) {
			path = c
		}
	}
	w, err := LoadWatch(path)
	return w, path, err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// saveWatchCopy : DB 목록 -> 사본 파일 (id 순서 = 같은 prefix 의 앞 줄 그대로). 임시 파일에 쓰고 바꿈
func saveWatchCopy(w *Watch, path string) error {
	type row struct {
		kind string
		e    WatchEntry
	}
	var rows []row
	w.reg.All(func(_ netip.Prefix, e WatchEntry) { rows = append(rows, row{"reg", e}) })
	w.white.All(func(_ netip.Prefix, e WatchEntry) { rows = append(rows, row{"white", e}) })
	slices.SortFunc(rows, func(a, b row) int { return cmp.Compare(a.e.Line, b.e.Line) })
	var b strings.Builder
	fmt.Fprintf(&b, "# hijackwatch DB watch_list copy %s (used when the DB is unreachable; do not edit = overwritten at next DB read)\n", time.Now().Format("2006-01-02 15:04:05"))
	clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
	for _, r := range rows {
		fmt.Fprintf(&b, "%s\t%v\t%d\t%d\t%s\n", r.kind, r.e.Prefix, r.e.AS, r.e.Category, clean.Replace(r.e.Descr))
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeWatchCopy : 사본 쓰기 + 실패는 기록만 (잠금 밖에서 부름)
func (d *daemon) writeWatchCopy(w *Watch) {
	if err := saveWatchCopy(w, d.statePath(watchCopyName)); err != nil {
		log.Printf("watch list copy : %v", err)
	}
}

// startWatchReload : DB 에서 다시 읽기 (goroutine). 이미 하는 중이면 다음에
func (d *daemon) startWatchReload(out chan<- watchResult) {
	if d.watchBusy {
		d.watchAgain = true
		return
	}
	d.watchBusy = true
	go func(db *sql.DB) {
		w, sum, err := loadWatchDB(db)
		out <- watchResult{w: w, sum: sum, err: err}
	}(d.dbw().db)
}

// applyWatchDB : 다시 읽은 목록을 씀 (main 루프). 바뀌었으면 열린 건의 예외 표시도 다시
func (d *daemon) applyWatchDB(r watchResult, out chan<- watchResult) {
	d.watchBusy = false
	d.mu.Lock()
	if r.err != nil {
		d.st.WatchErr = r.err.Error()
		log.Printf("watch list (DB) reload failed (keeping previous list) : %v", r.err)
	} else if r.sum != d.watchSum {
		d.j.watch, d.watchSum, d.st.WatchOK, d.st.WatchErr = r.w, r.sum, time.Now(), ""
		nr, nw := r.w.Counts()
		mv, cl := d.rewatch()
		n := d.rewhite()
		log.Printf("watch list (DB) changed : reg %d / white %d, open cases: registration line changed %d / closed %d / white flag changed %d", nr, nw, mv, cl, n)
		defer d.writeWatchCopy(r.w)
	} else {
		d.st.WatchOK = time.Now()
	}
	d.mu.Unlock()
	if d.watchAgain {
		d.watchAgain = false
		d.startWatchReload(out)
	}
}

// rewhite : 열린 감시 대역 건의 예외 (white) 를 지금 목록으로 다시 봄 (기존 RegisterWhite / DeleteWhite 가 hijacked 행을 고치는 것과 같음).
// 바뀐 건은 근거 글 (예외 줄) 도 고치고 DB 에 다시 씀. 잠금 안. 돌려줌 = 바뀐 수
func (d *daemon) rewhite() int {
	n := 0
	for _, e := range d.es.open {
		if !e.Watch {
			continue
		}
		w, ok := d.j.watch.WhiteMatch(e.Prefix, e.Origin, e.Path)
		if ok == e.White {
			continue
		}
		e.White = ok
		keep := e.Reasons[:0:0]
		sc := strings.Fields(e.RScore)    // 근거마다 점수, 글과 같이 빼고 넣음
		scOK := len(sc) == len(e.Reasons) // 11-25 전 건 = 점수 없음 -> 그대로 비움
		var keepSc []string
		for i, s := range e.Reasons {
			if !isWhiteText(s) {
				keep = append(keep, s)
				if scOK {
					keepSc = append(keepSc, sc[i])
				}
				continue
			}
			// 뺀 White List 근거의 점수를 되돌림 (11-26 전 글 "예외 .." = 0 점)
			if scOK {
				n, _ := strconv.Atoi(sc[i])
				e.Score -= n
			} else if strings.HasPrefix(s, whitePrefix) {
				e.Score -= scoreWhite
			}
		}
		if ok {
			keep = append(keep, d.es.intern(whiteText(w)))
			keepSc = append(keepSc, strconv.Itoa(scoreWhite))
			e.Score += scoreWhite
		}
		e.Reasons, e.RScore, e.Level = keep, "", levelFor(e.Score, e.Level == "high") // 하이제킹 규칙은 REG / White 와 상관없음 = high 그대로
		if scOK {
			e.RScore = d.es.intern(strings.Join(keepSc, " "))
		}
		d.dbAdd(e)
		n++
	}
	return n
}

// rewatch : 열린 집중 감시 대역 건을 지금 목록으로 다시 봄 (목록을 바꾼 뒤 / 시작할 때, 잠금 안. 11-25 : 구분을 옮겨도 열린 건이 옛 구분에 남았음).
// 이제 등록 대역 밖이거나 등록 AS 가 맞으면 닫음 (이유 "감시 목록 바뀜"), 맞은 등록 줄 (구분 / prefix / AS / 설명) 이 바뀌었으면 고치고 근거 글도.
// 돌려줌 = (고친 수, 닫은 수)
func (d *daemon) rewatch() (moved, closed int) {
	now := time.Now().UTC().Format(bmpTime)
	var gone []*Event
	for _, e := range d.es.open {
		if !e.Watch {
			continue
		}
		w, found, allowed := d.j.watch.Match(e.Prefix, e.Origin, e.Path)
		if !found || allowed {
			gone = append(gone, e)
			continue
		}
		if w.Category == e.WatchCategory && w.Prefix == e.WatchPrefix && w.AS == e.WatchAS && w.Descr == e.WatchDescr {
			continue
		}
		e.WatchPrefix, e.WatchAS, e.WatchDescr, e.WatchCategory = w.Prefix, w.AS, w.Descr, w.Category
		for i, r := range e.Reasons {
			if strings.HasPrefix(r, "Watch-range ") || strings.HasPrefix(r, "감시 대역 ") || strings.HasPrefix(r, "집중 감시 대역 ") { // 지금 글 (영어) + 옛 한국어 글 // 지금 글 + 옛 한국어 글 (감시 대역 오류)
				e.Reasons[i] = d.es.intern(watchText(w, e.Origin))
			}
		}
		d.dbAdd(e)
		moved++
	}
	for _, e := range gone {
		d.es.close(e, now, "watch")
	}
	return moved, len(gone)
}

// whitePrefix / whiteText : White List 근거 글 (judge.go checkWatch 도 씀). 11-26 전 글 = "예외 .." (0 점)
const whitePrefix = "White List "

// isWhiteText : White List 근거 글인지 (지금 글 + 옛 글)
func isWhiteText(s string) bool {
	return strings.HasPrefix(s, whitePrefix) || strings.HasPrefix(s, "예외 ") // 11-26 전 한국어 글 포함
}

func whiteText(w WatchEntry) string {
	return fmt.Sprintf("%s%v AS%d (%s): no mail", whitePrefix, w.Prefix, w.AS, w.Descr)
}

// addWhite / delWhite : 화면에서 예외 등록 / 삭제 (DB). 기록 watch_log
func addWhite(db *sql.DB, p netip.Prefix, as uint32, cat int, descr, who string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, "INSERT INTO watch_list (kind, prefix, family, plen, asn, category, descr, who) VALUES ('white', ?, ?, ?, ?, ?, ?, ?)",
		p.String(), family(p), p.Bits(), as, cat, cut(descr, 255), cut(basisScreen(who), 64))
	if err != nil {
		return err
	}
	return watchLog(ctx, db, "add", "white", p, as, cat, descr, who)
}

func delWhite(db *sql.DB, p netip.Prefix, as uint32, cat int, who string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := db.ExecContext(ctx, "DELETE FROM watch_list WHERE kind = 'white' AND prefix = ? AND asn = ? AND category = ?", p.String(), as, cat)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		err = watchLog(ctx, db, "delete", "white", p, as, cat, "", who)
	}
	return n, err
}

// basisScreen / basisImport : watch_list.who (등록 근거) 글
func basisScreen(addr string) string { return "screen " + addr }
func basisImport() string            { return "bulk " + time.Now().Format("2006-01-02") }

// sqlExec : *sql.DB 또는 *sql.Tx
type sqlExec interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func watchLog(ctx context.Context, db sqlExec, action, kind string, p netip.Prefix, as uint32, cat int, descr, who string) error {
	_, err := db.ExecContext(ctx, "INSERT INTO watch_log (action, kind, prefix, asn, category, descr, who) VALUES (?, ?, ?, ?, ?, ?, ?)",
		action, kind, p.String(), as, cat, cut(descr, 255), cut(who, 64))
	return err
}

// runImportWatch : -import-watch <파일> [-undo]. 파일 = -kr-watch 결과 꼴 (reg / white 줄 = 넣기, del 줄 = reg 지우기, del white 줄 = 예외 지우기).
// undo = 거꾸로 (넣은 줄을 지우고 지운 줄을 다시 넣음). 한 트랜잭션, 바꾼 줄마다 watch_log (who = import <파일 이름>).
// 상주 중인 hijackwatch 는 1 분 안에 다시 읽음
func runImportWatch(conf, file string, undo bool) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if cfg.DB.Host == "" {
		return fmt.Errorf("config [db] host is missing (if the watch list is a file, edit the file)")
	}
	ops, err := readWatchOps(file, undo)
	if err != nil {
		return err
	}
	db, err := openDB(cfg.DB)
	if err != nil {
		return err
	}
	defer db.Close()
	added, deleted, err := applyWatchOps(db, ops, "import "+filepath.Base(file))
	logf("watch list %s%s : %d lines, inserted %d, deleted %d (the rest were already in that state)", file, map[bool]string{true: " (undo)"}[undo], len(ops), added, deleted)
	return err
}

// watchOp : 넣기 (add) / 지우기 (del) 하나
type watchOp struct {
	add  bool
	kind string // reg / white
	e    WatchEntry
}

// readWatchOps : 파일 -> 할 일 (undo 면 add / del 을 바꿈)
func readWatchOps(file string, undo bool) ([]watchOp, error) {
	var ops []watchOp
	var perr error
	n := 0
	err := eachLine(file, func(line string) {
		n++
		if perr != nil || line == "" || line[0] == '#' {
			return
		}
		add := true
		if rest, ok := strings.CutPrefix(line, "del\t"); ok { // del <prefix>.. = reg 지우기, del white <prefix>.. = 예외 지우기
			add, line = false, rest
			if !strings.HasPrefix(rest, "reg\t") && !strings.HasPrefix(rest, "white\t") {
				line = "reg\t" + rest
			}
		}
		kind, e, err := parseWatchLine(line, n)
		if err != nil {
			perr = fmt.Errorf("%s:%d : %v", file, n, err)
			return
		}
		ops = append(ops, watchOp{add != undo, kind, e})
	})
	if err == nil {
		err = perr
	}
	return ops, err
}

// applyWatchOps : 한 트랜잭션으로 넣기 (INSERT IGNORE) / 지우기 + watch_log
func applyWatchOps(db *sql.DB, ops []watchOp, who string) (added, deleted int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	for _, o := range ops {
		p := o.e.Prefix
		var res sql.Result
		if o.add {
			res, err = tx.ExecContext(ctx, "INSERT IGNORE INTO watch_list (kind, prefix, family, plen, asn, category, descr, who) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
				o.kind, p.String(), family(p), p.Bits(), o.e.AS, o.e.Category, cut(o.e.Descr, 255), cut(basisImport(), 64))
		} else {
			res, err = tx.ExecContext(ctx, "DELETE FROM watch_list WHERE kind = ? AND prefix = ? AND asn = ? AND category = ?", o.kind, p.String(), o.e.AS, o.e.Category)
		}
		if err != nil {
			return 0, 0, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		action := "add"
		if o.add {
			added++
		} else {
			action = "delete"
			deleted++
		}
		if err = watchLog(ctx, tx, action, o.kind, p, o.e.AS, o.e.Category, o.e.Descr, who); err != nil {
			return 0, 0, err
		}
	}
	return added, deleted, tx.Commit()
}

// ---- 설정 화면 (websettings.go) : 등록 대역 / 예외 목록 보기, 넣기, 고치기, 지우기 ----

// watchRow : watch_list 한 줄 (화면)
type watchRow struct {
	ID     uint32
	Kind   string
	Prefix string
	AS     uint32
	Cat    int
	Descr  string
	Time   string
	Who    string
}

// watchFilter : 목록 거르기 (0 / "" = 모두). IDs 가 nil 이 아니면 그 번호만 (주소로 찾기)
type watchFilter struct {
	Kind   string
	Cat    int
	Fam    int
	AS     uint32
	Text   string // 설명 / prefix 앞부분
	IDs    []uint32
	Offset int
	Limit  int
}

// where : 조건 글 + 값
func (f watchFilter) where() (string, []any) {
	var cond []string
	var args []any
	add := func(c string, a ...any) { cond, args = append(cond, c), append(args, a...) }
	if f.Kind != "" {
		add("kind = ?", f.Kind)
	}
	if f.Cat > 0 {
		add("category = ?", f.Cat)
	}
	if f.Fam > 0 {
		add("family = ?", f.Fam)
	}
	if f.AS > 0 {
		add("asn = ?", f.AS)
	}
	if f.Text != "" {
		add("(descr LIKE ? OR prefix LIKE ?)", "%"+f.Text+"%", f.Text+"%")
	}
	if f.IDs != nil {
		if len(f.IDs) == 0 {
			add("FALSE")
		} else {
			ph := strings.TrimSuffix(strings.Repeat("?,", len(f.IDs)), ",")
			ids := make([]any, len(f.IDs))
			for i, v := range f.IDs {
				ids[i] = v
			}
			add("id IN ("+ph+")", ids...)
		}
	}
	if len(cond) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(cond, " AND "), args
}

// listWatchRows : 거른 목록 (id 순서) + 전체 수
func listWatchRows(ctx context.Context, db *sql.DB, f watchFilter) ([]watchRow, int, error) {
	w, args := f.where()
	var total int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM watch_list"+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rs, err := db.QueryContext(ctx, "SELECT id, kind, prefix, asn, category, descr, time_reg, who FROM watch_list"+w+
		" ORDER BY id LIMIT ? OFFSET ?", append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	var out []watchRow
	for rs.Next() {
		var r watchRow
		var t time.Time
		if err := rs.Scan(&r.ID, &r.Kind, &r.Prefix, &r.AS, &r.Cat, &r.Descr, &t, &r.Who); err != nil {
			return nil, 0, err
		}
		r.Time = t.Local().Format("2006-01-02 15:04")
		out = append(out, r)
	}
	return out, total, rs.Err()
}

// watchCounts : (종류, 구분) -> 줄 수
func watchCounts(ctx context.Context, db *sql.DB) (map[string]map[int]int, error) {
	rs, err := db.QueryContext(ctx, "SELECT kind, category, COUNT(*) FROM watch_list GROUP BY kind, category")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]map[int]int{"reg": {}, "white": {}}
	for rs.Next() {
		var kind string
		var cat, n int
		if err := rs.Scan(&kind, &cat, &n); err != nil {
			return nil, err
		}
		if out[kind] != nil {
			out[kind][cat] = n
		}
	}
	return out, rs.Err()
}

// watchRowByID : 한 줄 (없으면 sql.ErrNoRows)
func watchRowByID(ctx context.Context, db *sql.DB, id uint32) (watchRow, error) {
	var r watchRow
	var t time.Time
	err := db.QueryRowContext(ctx, "SELECT id, kind, prefix, asn, category, descr, time_reg, who FROM watch_list WHERE id = ?", id).
		Scan(&r.ID, &r.Kind, &r.Prefix, &r.AS, &r.Cat, &r.Descr, &t, &r.Who)
	r.Time = t.Local().Format("2006-01-02 15:04")
	return r, err
}

// addWatchRow : 넣기 + watch_log. 같은 (종류, prefix, AS, 구분) 이 있으면 오류
func addWatchRow(db *sql.DB, kind string, p netip.Prefix, as uint32, cat int, descr, who string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO watch_list (kind, prefix, family, plen, asn, category, descr, who) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		kind, p.String(), family(p), p.Bits(), as, cat, cut(descr, 255), cut(basisScreen(who), 64)); err != nil {
		return err
	}
	if err := watchLog(ctx, tx, "add", kind, p, as, cat, descr, who); err != nil {
		return err
	}
	return tx.Commit()
}

// updateWatchRow : 고치기 (prefix / AS / 구분 / 설명) + watch_log (update = 새 값, 설명 칸에 옛 값도)
func updateWatchRow(db *sql.DB, id uint32, p netip.Prefix, as uint32, cat int, descr, who string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old, err := watchRowByID(ctx, db, id)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE watch_list SET prefix = ?, family = ?, plen = ?, asn = ?, category = ?, descr = ?, who = ? WHERE id = ?",
		p.String(), family(p), p.Bits(), as, cat, cut(descr, 255), cut(basisScreen(who), 64), id); err != nil {
		return err
	}
	note := fmt.Sprintf("%s (was : %s AS%d category %d %s)", descr, old.Prefix, old.AS, old.Cat, old.Descr)
	if err := watchLog(ctx, tx, "update", old.Kind, p, as, cat, note, who); err != nil {
		return err
	}
	return tx.Commit()
}

// delWatchRow : 번호로 지우기 + watch_log. 지운 줄을 돌려줌
func delWatchRow(db *sql.DB, id uint32, who string) (watchRow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old, err := watchRowByID(ctx, db, id)
	if err != nil {
		return old, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return old, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM watch_list WHERE id = ?", id); err != nil {
		return old, err
	}
	p, _ := netip.ParsePrefix(old.Prefix)
	if err := watchLog(ctx, tx, "delete", old.Kind, p, old.AS, old.Cat, old.Descr, who); err != nil {
		return old, err
	}
	return old, tx.Commit()
}

// watchLogRow : 바꾼 기록 한 줄
type watchLogRow struct {
	Time, Action, Kind, Prefix, Descr, Who string
	AS                                     uint32
	Cat                                    int
}

// recentWatchLog : 최근 바꾼 기록 n 줄 (새것부터)
func recentWatchLog(ctx context.Context, db *sql.DB, n int) ([]watchLogRow, error) {
	rs, err := db.QueryContext(ctx, "SELECT time, action, kind, prefix, asn, category, descr, who FROM watch_log ORDER BY id DESC LIMIT ?", n)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []watchLogRow
	for rs.Next() {
		var r watchLogRow
		var t time.Time
		if err := rs.Scan(&t, &r.Action, &r.Kind, &r.Prefix, &r.AS, &r.Cat, &r.Descr, &r.Who); err != nil {
			return nil, err
		}
		r.Time = t.Local().Format("2006-01-02 15:04:05")
		out = append(out, r)
	}
	return out, rs.Err()
}
