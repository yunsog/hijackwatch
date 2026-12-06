// SPDX-License-Identifier: Apache-2.0

package main

// incident.go : 실제 하이제킹 이력 (사람이 확인한 것). 자동 판정 이력 (event) 과 따로 표 incident.
// 11-25 : 기존 nms hijack DB 의 hijacked / hijacked6 confirm=1 (nms 화면 "하이제킹 이력") 을 옮김 = source 'nms'.
//   옮기기 = nms 쪽에서 읽기만 해서 뽑은 TSV (data/import/nms_hijack_confirmed.tsv) 를 -import-incidents 로 넣음 (같은 줄은 한 번만).
// 시각 : 파일은 nms 서버 시각 (KST) -> DB 는 UTC (다른 표와 같음), 화면은 이 서버 시각.

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const incidentSchema = `CREATE TABLE IF NOT EXISTS incident (
  id           BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
  source       VARCHAR(16)      NOT NULL,
  prefix       VARCHAR(49)      NOT NULL,
  plen         TINYINT UNSIGNED NOT NULL,
  family       TINYINT UNSIGNED NOT NULL,
  origin       INT UNSIGNED     NOT NULL,
  origin_name  VARCHAR(64)      NOT NULL DEFAULT '',
  router       VARCHAR(45)      NOT NULL DEFAULT '',
  router_name  VARCHAR(64)      NOT NULL DEFAULT '',
  peer         VARCHAR(45)      NOT NULL DEFAULT '',
  peer_as      INT UNSIGNED     NOT NULL DEFAULT 0,
  peer_name    VARCHAR(64)      NOT NULL DEFAULT '',
  path         TEXT             NOT NULL,
  watch_prefix VARCHAR(49)      NOT NULL DEFAULT '',
  watch_as     INT UNSIGNED     NOT NULL DEFAULT 0,
  watch_descr  VARCHAR(255)     NOT NULL DEFAULT '',
  category     TINYINT UNSIGNED NOT NULL DEFAULT 0,
  time_start   DATETIME         NOT NULL,
  time_end     DATETIME         NULL,
  time_mail    DATETIME         NULL,
  note         VARCHAR(255)     NOT NULL DEFAULT '',
  score        SMALLINT         NOT NULL DEFAULT 0,
  reasons      TEXT             NULL,
  UNIQUE KEY u_item (source, prefix, router, peer, origin, time_start),
  KEY k_prefix (prefix),
  KEY k_cat (category, time_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// incidentCols : 가져오기 파일 칸 (hj_export.py 와 같은 순서)
const incidentCols = 16

// runImportIncidents : -import-incidents <파일> ([db] 설정의 DB 에 넣음). 돌려줌 = (읽은 줄, 새로 넣은 줄)
func runImportIncidents(conf, file string) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if cfg.DB.Host == "" {
		return fmt.Errorf("config [db] host is missing")
	}
	db, err := openDB(cfg.DB)
	if err != nil {
		return err
	}
	defer db.Close()
	n, added, bad, err := importIncidents(db, file, "nms", time.Local)
	logf("real hijack history : %s lines read %d, newly added %d, already present %d, bad lines %d", file, n, added, n-added-bad, bad)
	return err
}

// importIncidents : TSV -> incident (INSERT IGNORE = 같은 (출처, prefix, 라우터, peer, origin, 시작) 은 한 번만)
func importIncidents(db *sql.DB, file, source string, loc *time.Location) (n, added, bad int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err = db.ExecContext(ctx, incidentSchema); err != nil {
		return
	}
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		n++
		args, ok := incidentArgs(strings.Split(line, "\t"), source, loc)
		if !ok {
			bad++
			continue
		}
		res, e := tx.ExecContext(ctx, "INSERT IGNORE INTO incident (source, prefix, plen, family, origin, origin_name, router, router_name, peer, peer_as, peer_name,"+
			" path, watch_prefix, watch_as, watch_descr, category, time_start, time_end, time_mail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", args...)
		if e != nil {
			return n, added, bad, e
		}
		if k, _ := res.RowsAffected(); k > 0 {
			added++
		}
	}
	if err = sc.Err(); err != nil {
		return
	}
	err = tx.Commit()
	return
}

// incidentArgs : 파일 한 줄 -> INSERT 값. 시각은 loc (KST) -> UTC, 2000 년 전 / 빈 칸 = 없음 (NULL)
func incidentArgs(c []string, source string, loc *time.Location) ([]any, bool) {
	if len(c) != incidentCols {
		return nil, false
	}
	p, err := netip.ParsePrefix(c[0])
	origin, e1 := strconv.ParseUint(c[1], 10, 32)
	peerAS, _ := strconv.ParseUint(c[6], 10, 32)
	wAS, _ := strconv.ParseUint(c[10], 10, 32)
	cat, _ := strconv.Atoi(c[12])
	start, ok := kstTime(c[13], loc)
	if err != nil || e1 != nil || !ok {
		return nil, false
	}
	end, endOK := kstTime(c[14], loc)
	mail, mailOK := kstTime(c[15], loc)
	null := func(t time.Time, ok bool) any {
		if !ok {
			return nil
		}
		return t
	}
	p = p.Masked()
	return []any{source, p.String(), p.Bits(), family(p), origin, cut(c[2], 64), c[3], cut(c[4], 64), c[5], peerAS, cut(c[7], 64),
		strings.TrimSpace(c[8]), c[9], wAS, cut(c[11], 255), cat, start, null(end, endOK), null(mail, mailOK)}, true
}

// kstTime : "2006-01-02 15:04:05" (loc) -> UTC. 2000 년 이전 (기존 DB 의 "없음" = 2000-01-01) 이면 false
func kstTime(s string, loc *time.Location) (time.Time, bool) {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(s), loc)
	if err != nil || t.Year() <= 2000 {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// incidentMark : 이력 화면에서 고른 묶음 (자동 판정 event) 을 실제 하이제킹 이력 (incident, source 'hijackwatch') 으로 옮김 (11-30 사용자).
// it = "종류 prefix origin 발생번호" (webtmpl.go hgrow 의 checkbox 값), 종류 = alert / white / world. 묶음의 닫힌 줄 (라우터 / peer 마다) 을
// 그대로 넣음 (INSERT IGNORE = 같은 줄은 한 번만). 국제 (world) 는 category 0. 돌려줌 = (넣은 묶음, 새 줄, 이미 있던 줄)
// scope = 바꿀 수 있는 구분 (nil = 전체, Operator = 그룹 : 그 밖 구분의 줄은 넣지 않음, auth.go)
func incidentMark(ctx context.Context, db *sql.DB, items []string, note string, names *ASNames, scope *ViewDef) (groups, added, dup int, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	for _, it := range items {
		f := strings.Fields(it)
		if len(f) != 4 || (f[0] != "alert" && f[0] != "white" && f[0] != "world") {
			continue
		}
		p, e1 := netip.ParsePrefix(f[1])
		as, e2 := strconv.ParseUint(f[2], 10, 32)
		if e1 != nil || e2 != nil {
			continue
		}
		_, where, args := detailWhere(f[0], 0, p.Masked().String(), uint32(as), f[3])
		if w, a, ok := scopeWhere(scope, f[0] == "world", "watch_category"); !ok {
			continue
		} else {
			where, args = where+w, append(args, a...)
		}
		res, e := tx.ExecContext(ctx, "INSERT IGNORE INTO incident (source, prefix, plen, family, origin, origin_name, router, router_name, peer, peer_as, path,"+
			" watch_prefix, watch_as, watch_descr, category, time_start, time_end, note, score, reasons) SELECT 'hijackwatch', prefix, plen, family, origin, ?, router, router_name,"+
			" peer, peer_as, path, watch_prefix, watch_as, watch_descr, watch_category, time_first, time_end, ?, score, reasons FROM event WHERE "+where,
			append([]any{cut(names.Short(uint32(as)), 64), cut(note, 255)}, args...)...)
		if e != nil {
			return groups, added, dup, e
		}
		var all int
		if e := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM event WHERE "+where, args...).Scan(&all); e != nil {
			return groups, added, dup, e
		}
		k, _ := res.RowsAffected()
		groups, added, dup = groups+1, added+int(k), dup+all-int(k)
	}
	err = tx.Commit()
	return
}

// incidentFill : 11-30 판 전에 이력 화면에서 넣은 줄 (근거 칸 없음) 의 점수 / 근거를 event 에서 채움 (시작할 때, 채울 줄이 없으면 아무것도 안 함).
// 같은 줄 = prefix / origin / 라우터 / peer 같고 시작 시각 1 초 안 (incident 는 초까지)
func incidentFill(ctx context.Context, db *sql.DB) (int64, error) {
	res, err := db.ExecContext(ctx, "UPDATE incident i JOIN event e ON e.prefix = i.prefix AND e.origin = i.origin AND e.router = i.router AND e.peer = i.peer"+
		" AND e.time_first > i.time_start - INTERVAL 1 SECOND AND e.time_first < i.time_start + INTERVAL 1 SECOND"+
		" SET i.score = e.score, i.reasons = e.reasons WHERE i.source = 'hijackwatch' AND i.reasons IS NULL")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// incidentUnmark : 실제 하이제킹 이력에서 이 화면이 넣은 줄 (source 'hijackwatch') 만 뺌 (잘못 넣었을 때). it = "prefix origin".
// nms 에서 옮긴 줄은 그대로. 돌려줌 = 지운 줄
// scope = 뺄 수 있는 구분 (nil = 전체, 국제 = category 0)
func incidentUnmark(ctx context.Context, db *sql.DB, items []string, scope *ViewDef) (n int, err error) {
	sw, sa, ok := scopeWhere(scope, false, "category")
	if scope != nil && scope.World { // 국제 줄 (category 0) 도
		sw, sa = " AND category IN ("+strings.TrimSuffix(strings.Repeat("?, ", len(scope.Cats)+1), ", ")+")", append(sa, 0)
	} else if !ok {
		return 0, nil
	}
	for _, it := range items {
		f := strings.Fields(it)
		if len(f) != 2 {
			continue
		}
		p, e1 := netip.ParsePrefix(f[0])
		as, e2 := strconv.ParseUint(f[1], 10, 32)
		if e1 != nil || e2 != nil {
			continue
		}
		res, e := db.ExecContext(ctx, "DELETE FROM incident WHERE source = 'hijackwatch' AND prefix = ? AND origin = ?"+sw, append([]any{p.Masked().String(), as}, sa...)...)
		if e != nil {
			return n, e
		}
		k, _ := res.RowsAffected()
		n += int(k)
	}
	return
}

// incidentPage : 실제 하이제킹 이력 한 페이지 (시작 시각 최근 순). where 는 고정 글 + ? 값
func (d *daemon) incidentPage(ctx context.Context, where string, args []any, page int, base string) (webTable, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	db := d.dbw().db
	var t webTable
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM incident WHERE "+where, args...).Scan(&t.Total); err != nil {
		return t, err
	}
	t.Pages = max(1, (t.Total+webPage-1)/webPage)
	page = min(page, t.Pages-1)
	t.Page = page + 1
	rs, err := db.QueryContext(ctx, "SELECT prefix, origin, origin_name, router_name, peer, peer_as, peer_name, path, watch_prefix, watch_as, watch_descr,"+
		" category, source, time_start, time_end, note, COALESCE(reasons, '') FROM incident WHERE "+where+" ORDER BY time_start DESC, id DESC LIMIT ? OFFSET ?",
		append(args, webPage, page*webPage)...)
	if err != nil {
		return t, err
	}
	defer rs.Close()
	for rs.Next() {
		var row webRow
		var origin, peerAS, wAS uint32
		var src, note, reasons string
		var start time.Time
		var end *time.Time
		if err := rs.Scan(&row.Prefix, &origin, &row.OriginName, &row.Router, &row.Peer, &peerAS, &row.PeerName, &row.Path, &row.WPrefix, &wAS,
			&row.WDescr, &row.Cat, &src, &start, &end, &note, &reasons); err != nil {
			return t, err
		}
		if reasons != "" {
			row.Reasons = strings.Split(reasons, "\n")
		}
		row.Origin, row.OriginNum, row.PeerAS, row.WAS = asText(origin), origin, asText(peerAS), asText(wAS)
		const f = "2006-01-02 15:04:05"
		row.First = start.Local().Format(f)
		if end != nil {
			row.End = end.Local().Format(f)
		}
		row.Why = src
		if note != "" {
			row.Why += " · " + note
		}
		t.Rows = append(t.Rows, row)
	}
	if page > 0 {
		t.Prev = base + "&p=" + strconv.Itoa(page-1)
	}
	if page < t.Pages-1 {
		t.Next = base + "&p=" + strconv.Itoa(page+1)
	}
	return t, rs.Err()
}

// scopeWhere : 구분 제한 조건 (" AND 칸 IN (?, ..)" + 값). scope nil = 제한 없음.
// world = 국제 줄 (감시 대역 밖, 구분 없음) = scope 에 국제가 있어야 (ok = false 면 그 줄은 건너뜀)
func scopeWhere(scope *ViewDef, world bool, col string) (string, []any, bool) {
	switch {
	case scope == nil:
		return "", nil, true
	case world:
		return "", nil, scope.World
	case len(scope.Cats) == 0:
		return "", nil, false
	}
	args := make([]any, len(scope.Cats))
	for i, c := range scope.Cats {
		args[i] = c
	}
	return " AND " + col + " IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", ") + ")", args, true
}
