// SPDX-License-Identifier: Apache-2.0

package main

// webhist.go : 이력 화면 (/history) 의 (prefix, origin) 묶음 표 (11-26 사용자 : /watch 처럼 묶음).
// DB 에서 묶고 (GROUP BY prefix, origin) 페이지로 자른 뒤, 보일 묶음마다 대표 줄 하나를 더 읽음
// (닫힌 경보 = 점수가 가장 높은 줄, 실제 하이제킹 = 가장 먼저 시작한 줄) -> AS Path (예) / 감시 칸 / 근거.
// prefix 화면의 닫힌 건 / 실제 하이제킹 표는 한 prefix 안이라 묶지 않음 (web.go historyPage, incident.go incidentPage).

import (
	"cmp"
	"context"
	"database/sql"
	"html/template"
	"strconv"
	"strings"
	"time"
)

// histRow : 이력 표 한 줄 = (prefix, origin) 묶음. susRow (/watch 줄) + 종료 / 이유
type histRow struct {
	susRow
	End  string // 가장 늦은 종료 ("" = 아직 열린 줄이 있음, 실제 하이제킹만)
	Why  string // 닫힌 까닭 (여럿이면 ", ") / 실제 하이제킹은 출처 · 메모
	Kind string // 이력 종류 (real / alert / white / world, 링크 / 칸). real = 점수 / 근거 칸 없음
	Ep   uint64 // 발생 번호 (world = 종료된 하이제킹 : 발생마다 한 줄, 0 = 11-27 판 전 줄 묶음)
	// 고르기 칸 (web.go histPick) : PickCol = 칸 있음, Pick = checkbox 값 ("" = 고를 수 없음)
	PickCol bool
	Pick    string
}

// histTable : 이력 표 (webTable 꼴, 줄만 묶음)
type histTable struct {
	Title, Icon, Kind string // Kind = real / alert / white
	Total             int    // 묶음 수
	Lines             int    // 묶기 전 줄 수
	Rows              []histRow
	Page, Pages       int
	Prev, Next        string
	PKey              string
	Heads             []webHead // 정렬 헤더 (국제 화면의 종료된 하이제킹 표만, 없으면 hghead)
	Pick              string    // 고르기 양식 (web.go histPick) : add = 실제 하이제킹 이력에 넣기, del = 빼기, "" = 없음
	PickCat           string    // 양식이 끝나고 돌아갈 구분 (cat 값 / world)
	Head              string    // 머리 종류 (hghead, "" = Kind). realw = 국제 실제 하이제킹 (감시 대역 칸 대신 피해 AS)
}

// histPage : 묶음 n 개를 페이지로 자름. 돌려줌 = OFFSET (보일 페이지 첫 묶음)
func (t *histTable) histPage(page int, base string) int {
	t.Pages = max(1, (t.Total+webPage-1)/webPage)
	page = min(max(page, 0), t.Pages-1)
	t.Page = page + 1
	key := cmp.Or(t.PKey, "p") // 국제 화면의 닫힌 표 = wp (위 표가 p)
	if page > 0 {
		t.Prev = base + "&" + key + "=" + strconv.Itoa(page-1)
	}
	if page < t.Pages-1 {
		t.Next = base + "&" + key + "=" + strconv.Itoa(page+1)
	}
	return page * webPage
}

// hgKey : 묶음 열쇠 (DB 글 그대로)
type hgKey struct {
	prefix string
	origin uint32
	ep     uint64 // 발생 번호 (world 만, 나머지 = 0)
}

// inList : "?, ?, .." (n 개)
func inList(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

// eventGroups : 하이제킹 의심 이력 (event) 묶음 한 페이지. order = ORDER BY 앞 글 (web.go closedSQL, "" = 닫힌 시각 최근 순).
// 같으면 닫힌 시각 (묶음의 가장 늦은) 최근 순
func (d *daemon) eventGroups(ctx context.Context, lang, kind, where string, args []any, page int, base, order string) (histTable, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	db := d.dbw().db
	d.mu.Lock()
	names := d.asn
	d.mu.Unlock()
	var t histTable
	if kind == "world" { // 국제 화면 (/suspects) 의 두 번째 표
		t.PKey = "wp"
	}
	ep, gb := "0", "prefix, origin" // 묶음 = (prefix, origin). GROUP BY 에 숫자 0 을 쓰면 MySQL 은 칸 번호로 봄 (Error 1054) = gb 에는 안 넣음
	if kind == "world" {
		ep, gb = "episode", "prefix, origin, episode" // 11-27 사용자 : 종료된 하이제킹 = 발생마다 한 줄 (prefix, origin, 발생 번호)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(DISTINCT prefix, origin, "+ep+"), COUNT(*) FROM event WHERE "+where, args...).Scan(&t.Total, &t.Lines); err != nil {
		return t, err
	}
	off := t.histPage(page, base)
	if order != "" {
		order += ", "
	}
	rs, err := db.QueryContext(ctx, "SELECT prefix, origin, "+ep+", COUNT(DISTINCT router), COUNT(DISTINCT router, peer), MIN(time_first), MAX(time_end), SUM(time_end IS NULL),"+
		" GROUP_CONCAT(DISTINCT end_why ORDER BY end_why) FROM event WHERE "+where+
		" GROUP BY "+gb+" ORDER BY "+order+"MAX(time_end) DESC, prefix, origin LIMIT ? OFFSET ?", append(args, webPage, off)...)
	if err != nil {
		return t, err
	}
	defer rs.Close()
	keys := map[hgKey]int{} // 묶음 -> t.Rows 번호
	seenPfx := map[string]bool{}
	var prefixes []any
	for rs.Next() {
		var row histRow
		var routers int
		var first time.Time
		var end sql.NullTime
		var open int
		var whys string
		if err := rs.Scan(&row.Prefix, &row.OriginNum, &row.Ep, &routers, &row.Peers, &first, &end, &open, &whys); err != nil {
			return t, err
		}
		row.Origin, row.OriginName, row.Routers = asText(row.OriginNum), names.Short(row.OriginNum), strconv.Itoa(routers)
		const f = "2006-01-02 15:04:05"
		row.First = first.Local().Format(f)
		if open > 0 || !end.Valid { // 열린 줄이 있음 (발생 추이 화면의 목록) = 종료 "진행 중", 기간 = 지금까지
			row.Dur = durSpan(time.Since(first), lang)
		} else {
			row.End, row.Dur = end.Time.Local().Format(f), durSpan(end.Time.Sub(first), lang)
		}
		var ws []string
		for w := range strings.SplitSeq(whys, ",") {
			ws = append(ws, endWhyName(w, lang))
		}
		row.Why = strings.Join(ws, ", ")
		row.WCols, row.Kind = true, kind
		k := hgKey{row.Prefix, row.OriginNum, row.Ep}
		if !seenPfx[row.Prefix] {
			seenPfx[row.Prefix] = true
			prefixes = append(prefixes, row.Prefix)
		}
		keys[k] = len(t.Rows)
		t.Rows = append(t.Rows, row)
	}
	if err := rs.Err(); err != nil || len(t.Rows) == 0 {
		return t, err
	}
	// 대표 줄 = 묶음 안에서 점수가 가장 높은 줄 (같으면 나중 줄, /watch groupEvents 와 같은 뜻)
	rs2, err := db.QueryContext(ctx, "SELECT prefix, origin, "+ep+", path, watch_prefix, watch_as, watch_descr, watch_category, score, level, reasons FROM event WHERE "+
		where+" AND prefix IN ("+inList(len(prefixes))+") ORDER BY score DESC, id DESC", append(args, prefixes...)...)
	if err != nil {
		return t, err
	}
	defer rs2.Close()
	done := map[hgKey]bool{}
	for rs2.Next() {
		var k hgKey
		var path, wp, descr, reasons, level string
		var was uint32
		var cat, score int
		if err := rs2.Scan(&k.prefix, &k.origin, &k.ep, &path, &wp, &was, &descr, &cat, &score, &level, &reasons); err != nil {
			return t, err
		}
		i, ok := keys[k]
		if !ok || done[k] {
			continue
		}
		done[k] = true
		r := &t.Rows[i]
		r.Path, r.WPrefix, r.WAS, r.WDescr, r.Cat = strings.TrimSpace(path), wp, asText(was), descr, cat
		r.Score, r.Level, r.Reasons = score, level, strings.Split(reasons, "\n")
	}
	return t, rs2.Err()
}

// incidentGroups : 실제 하이제킹 이력 (incident) 묶음 한 페이지. 발생 (묶음의 가장 이른 시작) 최근 순
func (d *daemon) incidentGroups(ctx context.Context, lang, where string, args []any, page int, base string) (histTable, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	db := d.dbw().db
	d.mu.Lock()
	names := d.asn
	d.mu.Unlock()
	var t histTable
	if err := db.QueryRowContext(ctx, "SELECT COUNT(DISTINCT prefix, origin), COUNT(*) FROM incident WHERE "+where, args...).Scan(&t.Total, &t.Lines); err != nil {
		return t, err
	}
	off := t.histPage(page, base)
	rs, err := db.QueryContext(ctx, "SELECT prefix, origin, COUNT(DISTINCT router), COUNT(DISTINCT router, peer), MIN(time_start), MAX(time_end), SUM(time_end IS NULL),"+
		" GROUP_CONCAT(DISTINCT source), COALESCE(GROUP_CONCAT(DISTINCT NULLIF(note, '') SEPARATOR ' · '), '') FROM incident WHERE "+where+
		" GROUP BY prefix, origin ORDER BY MIN(time_start) DESC, prefix, origin LIMIT ? OFFSET ?", append(args, webPage, off)...)
	if err != nil {
		return t, err
	}
	defer rs.Close()
	keys := map[hgKey]int{}
	var prefixes []any
	now := time.Now()
	for rs.Next() {
		var row histRow
		var routers, open int
		var start time.Time
		var end sql.NullTime
		var src, note string
		if err := rs.Scan(&row.Prefix, &row.OriginNum, &routers, &row.Peers, &start, &end, &open, &src, &note); err != nil {
			return t, err
		}
		row.Origin, row.Routers, row.Kind = asText(row.OriginNum), strconv.Itoa(routers), "real"
		const f = "2006-01-02 15:04:05"
		row.First = start.Local().Format(f)
		if open == 0 && end.Valid { // 열린 줄이 하나라도 있으면 종료 칸 비움, 기간 = 지금까지
			row.End, row.Dur = end.Time.Local().Format(f), durSpan(end.Time.Sub(start), lang)
		} else {
			row.Dur = durSpan(now.Sub(start), lang)
		}
		row.Why = src
		if note != "" {
			row.Why += " · " + note
		}
		row.WCols = true
		k := hgKey{row.Prefix, row.OriginNum, 0}
		if _, ok := keys[k]; !ok {
			prefixes = append(prefixes, row.Prefix)
		}
		keys[k] = len(t.Rows)
		t.Rows = append(t.Rows, row)
	}
	if err := rs.Err(); err != nil || len(t.Rows) == 0 {
		return t, err
	}
	// 대표 줄 = 묶음 안에서 가장 먼저 시작한 줄
	rs2, err := db.QueryContext(ctx, "SELECT prefix, origin, origin_name, path, watch_prefix, watch_as, watch_descr, category, score, COALESCE(reasons, '') FROM incident WHERE "+
		where+" AND prefix IN ("+inList(len(prefixes))+") ORDER BY time_start, id", append(args, prefixes...)...)
	if err != nil {
		return t, err
	}
	defer rs2.Close()
	done := map[hgKey]bool{}
	for rs2.Next() {
		var k hgKey
		var oname, path, wp, descr, reasons string
		var was uint32
		var cat, score int
		if err := rs2.Scan(&k.prefix, &k.origin, &oname, &path, &wp, &was, &descr, &cat, &score, &reasons); err != nil {
			return t, err
		}
		i, ok := keys[k]
		if !ok || done[k] {
			continue
		}
		done[k] = true
		r := &t.Rows[i]
		r.OriginName = cmp.Or(oname, names.Short(k.origin)) // nms 에서 옮긴 이름, 없으면 asn.txt
		r.Path, r.WPrefix, r.WAS, r.WDescr, r.Cat = strings.TrimSpace(path), wp, asText(was), descr, cat
		if reasons != "" { // 이력 화면에서 넣은 줄 = 의심 근거 (펼침, 국제는 피해 AS)
			r.Score, r.Reasons = score, strings.Split(reasons, "\n")
		}
	}
	return t, rs2.Err()
}

// histGraph : 묶음 하나 (prefix, origin) 의 이력 줄 모두 (페이지 아님, 상한 5000) -> AS Path 그래프 (prefix 화면과 같은 pathGraph).
// table = event / incident, where / args = 그 묶음의 조건. 등록 AS 는 감시 대역 이름으로 (prefixRows 와 같음)
func (d *daemon) histGraph(ctx context.Context, lang, table, where string, args []any) (template.HTML, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d.mu.Lock()
	names := d.asn
	d.mu.Unlock()
	rs, err := d.dbw().db.QueryContext(ctx, "SELECT origin, path, watch_as, watch_descr FROM "+table+" WHERE "+where+" LIMIT 5000", args...)
	if err != nil {
		return "", 0, err
	}
	defer rs.Close()
	var rows []graphRow
	owner, ownerDescr := uint32(0), ""
	for rs.Next() {
		var g graphRow
		var was uint32
		var descr string
		if err := rs.Scan(&g.Origin, &g.Path, &was, &descr); err != nil {
			return "", 0, err
		}
		if owner == 0 && was != 0 && descr != "" {
			owner, ownerDescr = was, descr
		}
		rows = append(rows, g)
	}
	if err := rs.Err(); err != nil {
		return "", 0, err
	}
	return pathGraph(rows, func(a string) string {
		n, err := strconv.ParseUint(a, 10, 32)
		if err != nil {
			return ""
		}
		if uint32(n) == owner {
			return ownerDescr
		}
		return names.Short(uint32(n))
	}, lang), len(rows), nil
}
