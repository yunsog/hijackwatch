// SPDX-License-Identifier: Apache-2.0

package main

// webtime.go : 발생 추이 (/timeline) + 대시보드 구분 줄에 마우스를 올리면 보이는 24 시간 그래프 (11-28 사용자).
// 대량 하이제킹은 1 ~ 30 분 안에 사라져 나중에 대시보드를 열면 없음 -> DB 이력 (event) 으로 시간축 건수를 그림.
// 새로 쌓는 자료는 없음 : 열린 / 닫힌 건의 time_first ~ time_end (열린 건 = 지금) 구간을 칸 (1 분 / 10 분 / 1 시간) 에 나눔.
// 칸 값 = 그 칸 동안 한 번이라도 열려 있던 (prefix, origin) 묶음 수 = 대시보드 건수와 같은 기준 (web.go webIndex) :
//   구분 = 감시 대역 (watch = 1) 에서 예외 (white) 뺀 것, 국제 = 감시 대역 밖 (watch = 0) high / mid.
// 1 분 안에 생겼다 사라진 건도 그 칸에 셈 (때마다 찍는 방식이면 놓침).

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tlRowLimit = 500000           // 질의 행 상한 (넘으면 "일부만" 표시)
	tlCacheFor = 60 * time.Second // 셈 결과를 다시 쓰는 시간 (대시보드 60 초 새로 고침마다 질의하지 않게)
	tlW, tlH   = 1000, 100        // 선 그래프 SVG 좌표 (화면 폭 / 높이에 맞게 늘림)
	tlPad      = 3                // 위 / 아래 여백 (좌표, 0 과 최대값 선이 잘리지 않게)
	tlColors   = 8                // 선 색 수 (CSS --s1 .. --s8, 고정 순서)
)

// tlWhere : 대시보드 건수와 같은 기준의 행 (구분 = 예외 뺌, 국제 = high / mid. Well Known 하이제킹 빼기 = wkSQL 을 붙임)
const tlWhere = "((watch = 1 AND white = 0) OR (watch = 0 AND level IN ('high', 'mid')))"

// tlRange : 화면의 기간 단추
type tlRange struct {
	Name string
	Span time.Duration // 기간
	Step time.Duration // 칸
}

var tlRanges = []tlRange{ // 첫째 = 기본 (11-28 사용자 : 6h 뺌)
	{"24h", 24 * time.Hour, time.Minute},
	{"7d", 7 * 24 * time.Hour, 10 * time.Minute},
	{"30d", 30 * 24 * time.Hour, time.Hour},
}

// tlEv : DB 행 하나 (라우터 / peer 마다 줄)
type tlEv struct {
	key    string // 줄 열쇠 = 구분 번호 글 / world (webCatRow.Key 와 같음)
	prefix string
	origin uint32
	first  time.Time
	end    time.Time // zero = 아직 열림
}

// tlResult : 셈 결과 (start 부터 step 칸 n 개)
type tlResult struct {
	start   time.Time
	step    time.Duration
	n       int
	counts  map[string][]int // 줄 열쇠 -> 칸마다 묶음 수
	rows    int              // 읽은 행 수
	partial bool             // 행 상한을 넘음
	at      time.Time        // 센 시각 (캐시)
	err     error
}

// tlCache : 최근 셈 결과 (열쇠 = 시작 / 칸 / 개수). mu 동안 질의 = 같은 셈을 두 번 하지 않음
type tlCache struct {
	mu sync.Mutex
	m  map[string]*tlResult
}

// tlBuckets : 행들을 칸마다 묶음 수로 셈. 같은 (줄, prefix, origin) 의 여러 행 (router / peer, 다시 열림) 은 한 칸에 1 번만.
// 구간 = [first, end) (end 가 zero 면 now), 길이 0 인 행도 first 칸에 셈
func tlBuckets(evs []tlEv, start time.Time, step time.Duration, n int, now time.Time) map[string][]int {
	type gk struct {
		key, prefix string
		origin      uint32
	}
	end := start.Add(step * time.Duration(n))
	spans := map[gk][][2]int{} // 묶음 -> 칸 구간 [b1, b2] (둘 다 포함)
	for _, e := range evs {
		last := e.end
		if last.IsZero() {
			last = now
		}
		if !e.first.Before(end) || last.Before(start) {
			continue
		}
		from := e.first
		if from.Before(start) {
			from = start
		}
		b1 := int(from.Sub(start) / step)
		if last.After(e.first) {
			last = last.Add(-time.Nanosecond) // 끝 시각은 그 칸에 넣지 않음 (15:05:00 에 닫힘 = 15:04 칸까지)
		}
		if last.Before(start) { // start 에 닫힘 (나눗셈은 0 쪽으로 버려 -1ns 도 0 칸이 되므로 먼저 거름)
			continue
		}
		b2 := min(int(last.Sub(start)/step), n-1)
		k := gk{e.key, e.prefix, e.origin}
		spans[k] = append(spans[k], [2]int{b1, b2})
	}
	diff := map[string][]int{} // 줄 -> 차분 (칸 b1 에 +1, b2+1 에 -1)
	for k, ss := range spans {
		slices.SortFunc(ss, func(a, b [2]int) int { return a[0] - b[0] })
		df := diff[k.key]
		if df == nil {
			df = make([]int, n+1)
			diff[k.key] = df
		}
		done := -1 // 이 묶음을 이미 센 마지막 칸
		for _, s := range ss {
			from := max(s[0], done+1)
			if from <= s[1] {
				df[from]++
				df[s[1]+1]--
				done = s[1]
			}
		}
	}
	out := make(map[string][]int, len(diff))
	for key, df := range diff {
		c := make([]int, n)
		sum := 0
		for i := range n {
			sum += df[i]
			c[i] = sum
		}
		out[key] = c
	}
	return out
}

// tlCount : start 부터 step 칸 n 개의 셈 (캐시 60 초). DB 가 없으면 nil
func (d *daemon) tlCount(ctx context.Context, start time.Time, step time.Duration, n int) *tlResult {
	w := d.dbw()
	if w == nil {
		return nil
	}
	key := strconv.FormatInt(start.Unix(), 10) + "/" + step.String() + "/" + strconv.Itoa(n)
	c := &d.tl
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, r := range c.m { // 오래된 것 지움 (기간 / 끝을 바꿔 보면 쌓이므로)
		if now.Sub(r.at) > tlCacheFor {
			delete(c.m, k)
		}
	}
	if r := c.m[key]; r != nil {
		return r
	}
	r := &tlResult{start: start, step: step, n: n, at: now}
	var evs []tlEv
	evs, r.partial, r.err = tlQuery(ctx, w.db, start, start.Add(step*time.Duration(n)), d.wkSQL())
	r.rows = len(evs)
	r.counts = tlBuckets(evs, start, step, n, now)
	if c.m == nil {
		c.m = map[string]*tlResult{}
	}
	c.m[key] = r // 오류도 60 초 둠 (DB 가 죽었을 때 새로 고침마다 기다리지 않게)
	return r
}

// tlQuery : [start, end) 와 겹치는 행 (닫힌 시각 색인 k_end : 열린 행 + start 뒤에 닫힌 행). wk = wkSQL (Well Known 뺌, 없으면 "")
func tlQuery(ctx context.Context, db *sql.DB, start, end time.Time, wk string) ([]tlEv, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rs, err := db.QueryContext(ctx, "SELECT watch, watch_category, prefix, origin, time_first, time_end FROM event"+
		" WHERE (time_end > ? OR time_end IS NULL) AND time_first < ? AND "+tlWhere+wk+" LIMIT ?", start.UTC(), end.UTC(), tlRowLimit+1)
	if err != nil {
		return nil, false, err
	}
	defer rs.Close()
	var evs []tlEv
	for rs.Next() {
		var e tlEv
		var watch bool
		var cat int
		var tend sql.NullTime
		if err := rs.Scan(&watch, &cat, &e.prefix, &e.origin, &e.first, &tend); err != nil {
			return evs, false, err
		}
		e.key = "world"
		if watch {
			e.key = strconv.Itoa(cat)
		}
		if tend.Valid {
			e.end = tend.Time
		}
		evs = append(evs, e)
	}
	if len(evs) > tlRowLimit {
		return evs[:tlRowLimit], true, rs.Err()
	}
	return evs, false, rs.Err()
}

// tlSpan : 칸 글 "11-28 15:04 ~ 15:05" (끝 날짜가 다르면 "11-28 15:04 ~ 11-29 15:04")
func tlSpan(t time.Time, step time.Duration) string {
	a, b := t.Local(), t.Add(step).Local()
	f := "15:04"
	if a.Format("01-02") != b.Format("01-02") {
		f = "01-02 15:04"
	}
	return a.Format("01-02 15:04") + " ~ " + b.Format(f)
}

// fnum : 소수 한 자리
func fnum(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

// dashPop : 대시보드 줄마다 마우스를 올리면 보일 24 시간 선 그래프 (11-28 사용자 : 작은 막대 그래프 대신). 색 = 발생 추이 화면과 같음
// (국내 = 화면의 구분 순서, 국제 = 1). 누르면 발생 추이의 그 칸 목록. DB 가 없거나 오류면 비움
func (d *daemon) dashPop(ctx context.Context, list []webCatRow, view *ViewDef, lang string) {
	rg := tlRanges[0] // 24h, 1 분 칸
	n := int(rg.Span / rg.Step)
	end := time.Now().Truncate(rg.Step).Add(rg.Step)
	start := end.Add(-rg.Span)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r := d.tlCount(ctx, start, rg.Step, n)
	if r == nil || r.err != nil {
		return
	}
	colors := map[string]int{"world": 1}
	for i, nv := range d.navOf(view, lang) {
		colors[strconv.Itoa(nv.Category)] = i%tlColors + 1
	}
	base := "/timeline?r=" + rg.Name + "&end=" + strconv.FormatInt(end.Unix(), 10)
	ticks := tlTicks(start, rg.Span)
	for i := range list {
		row := &list[i]
		c := r.counts[row.Key]
		if c == nil {
			c = make([]int, n)
		}
		k := "dom"
		if row.World {
			k = "world"
		}
		ch := tlChartOf(k, fmt.Sprintf(tr(lang, "tl_24h"), row.Name), []tlLine{{Name: row.Name, Link: row.Link, Color: max(colors[row.Key], 1)}}, [][]int{c}, start, rg.Step, base+"&k="+k, -1)
		ch.Ticks = ticks
		row.Pop = &ch
	}
}

// worldCharts : 국제 화면 (/suspects) 위의 작은 국제 그래프 둘 = 최근 24 시간, 7 일 (11-28 사용자). DB 가 없거나 오류면 nil
func (d *daemon) worldCharts(ctx context.Context, view *ViewDef, lang string) []tlChart {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var out []tlChart
	for _, rg := range tlRanges[:2] { // 24h, 7d
		n := int(rg.Span / rg.Step)
		end := time.Now().Truncate(rg.Step).Add(rg.Step)
		start := end.Add(-rg.Span)
		r := d.tlCount(ctx, start, rg.Step, n)
		if r == nil || r.err != nil {
			return nil
		}
		c := r.counts["world"]
		if c == nil {
			c = make([]int, n)
		}
		world := tr(lang, "nav_world")
		title := fmt.Sprintf(tr(lang, map[string]string{"24h": "tl_24h", "7d": "tl_7d"}[rg.Name]), world)
		href := "/timeline?r=" + rg.Name + "&end=" + strconv.FormatInt(end.Unix(), 10) + "&k=world"
		ch := tlChartOf("world", title, []tlLine{{Name: world, Link: "/timeline?r=" + rg.Name, Color: 1}}, [][]int{c}, start, rg.Step, href, -1)
		ch.Ticks = tlTicks(start, rg.Span)
		out = append(out, ch)
	}
	return out
}

// tlLine : 그래프의 선 하나 (범례)
type tlLine struct {
	Name, Link string // 링크 = 지금 화면 (구분 = /watch, 국제 = /suspects)
	Color      int    // 색 번호 1 .. tlColors (CSS k1 .. k8)
	Max        int
}

// tlChart : 선 그래프 하나 (국내 = 구분마다 선, 국제 = 선 하나). 마우스 글 / 누르기는 틀의 JS (hwTLm / hwTL) 가 data- 값으로
type tlChart struct {
	Key, Title  string // Key = 목록 열쇠 (dom / world)
	Lines       []tlLine
	SVG         template.HTML
	Y           []tlTick // 왼쪽 숫자 (Style = bottom:%)
	Vals, Names string   // 선마다 칸 값 / 이름 (JSON)
	Href        string   // 누르면 갈 곳 (JS 가 &t= 를 붙임)
	Start, Step int64    // 첫 칸 (unix 초), 칸 (초)
	N           int
	Ticks       []tlTick // 시간축 눈금
}

// tlNice : 왼쪽 숫자 눈금 = 0 부터 1 / 2 / 5 x 10^k 간격, 4 칸 안. 돌려줌 = 맨 위 값, 눈금 값들
func tlNice(mx int) (int, []int) {
	st := 1
	for mul := 1; ; mul *= 10 {
		if st = mul; (mx+st-1)/st <= 4 {
			break
		}
		if st = 2 * mul; (mx+st-1)/st <= 4 {
			break
		}
		if st = 5 * mul; (mx+st-1)/st <= 4 {
			break
		}
	}
	top := max((mx+st-1)/st*st, st)
	var ticks []int
	for v := 0; v <= top; v += st {
		ticks = append(ticks, v)
	}
	return top, ticks
}

// tlY : 값 v 의 y 좌표 비율 (0 = 아래, 1 = 위, 여백 tlPad 안)
func tlY(v, top int) float64 {
	return (tlPad + float64(v)*(tlH-2*tlPad)/float64(top)) / tlH
}

// tlLines : 계단 선 그래프 SVG (칸 값이 바뀌는 곳에서만 꺾음 = 오래 같은 값이면 짧음). grid = 눈금 값 (가로 선), on = 고른 칸 (-1 = 없음, 세로 선)
func tlLines(cs [][]int, colors []int, top int, grid []int, on int) template.HTML {
	var b strings.Builder
	b.WriteString(`<svg class="tl-lines" viewBox="0 0 ` + strconv.Itoa(tlW) + " " + strconv.Itoa(tlH) + `" preserveAspectRatio="none" role="img">`)
	y := func(v int) string { return fnum(tlH * (1 - tlY(v, top))) }
	for _, g := range grid {
		b.WriteString(`<line class="tl-grid" x1="0" x2="` + strconv.Itoa(tlW) + `" y1="` + y(g) + `" y2="` + y(g) + `"/>`)
	}
	for k, c := range cs {
		if len(c) == 0 {
			continue
		}
		x := func(i int) string { return fnum(float64(i) * tlW / float64(len(c))) }
		b.WriteString(`<path class="tl-line k` + strconv.Itoa(colors[k]) + `" d="M0 ` + y(c[0]))
		for i := 1; i < len(c); i++ {
			if c[i] != c[i-1] {
				b.WriteString(" H" + x(i) + " V" + y(c[i]))
			}
		}
		b.WriteString(" H" + strconv.Itoa(tlW) + `"/>`)
	}
	if on >= 0 && len(cs) > 0 && on < len(cs[0]) {
		xo := fnum((float64(on) + .5) * tlW / float64(len(cs[0])))
		b.WriteString(`<line class="tl-on" x1="` + xo + `" x2="` + xo + `" y1="0" y2="` + strconv.Itoa(tlH) + `"/>`)
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// tlChartOf : 선 그래프 하나 만들기 (defs = 선, counts = 셈 결과, on = 고른 칸)
func tlChartOf(key, title string, lines []tlLine, cs [][]int, start time.Time, step time.Duration, href string, on int) tlChart {
	mx := 0
	colors := make([]int, len(lines))
	names := make([]string, len(lines))
	for i := range lines {
		lines[i].Max = slices.Max(append([]int{0}, cs[i]...))
		mx = max(mx, lines[i].Max)
		colors[i], names[i] = lines[i].Color, lines[i].Name
	}
	top, ticks := tlNice(mx)
	ch := tlChart{Key: key, Title: title, Lines: lines, SVG: tlLines(cs, colors, top, ticks, on), Href: href,
		Start: start.Unix(), Step: int64(step / time.Second), N: len(cs[0])}
	for _, v := range ticks {
		ch.Y = append(ch.Y, tlTick{template.CSS("bottom:" + fnum(tlY(v, top)*100) + "%"), commaInt(int64(v))})
	}
	vb, _ := json.Marshal(cs)
	nb, _ := json.Marshal(names)
	ch.Vals, ch.Names = string(vb), string(nb)
	return ch
}

// tlTick : 눈금 (Style = 시간축 left:% / 왼쪽 숫자 bottom:%)
type tlTick struct {
	Style template.CSS
	Text  string
}

// tlTab : 기간 단추
type tlTab struct {
	Name, Href string
	On         bool
}

// tlTicks : 눈금 6 개쯤 (칸 경계에 맞춤). 하루를 넘으면 날짜도
func tlTicks(start time.Time, span time.Duration) []tlTick {
	f := "15:04"
	if span > 24*time.Hour {
		f = "01-02"
	} else if span == 24*time.Hour {
		f = "01-02 15:04"
	}
	var out []tlTick
	for i := range 7 {
		t := start.Add(span * time.Duration(i) / 6)
		out = append(out, tlTick{template.CSS("left:" + fnum(float64(i)*100/6) + "%"), t.Local().Format(f)})
	}
	return out
}

// webTimeline : 발생 추이 (DB). r = 24h (기본) / 7d / 30d, end = 끝 (unix 초, 없으면 지금), k (dom = 국내 / world = 국제) + t = 그 칸 (unix 초) 에 열려 있던 묶음 목록.
// 그래프 = 국내 (화면 (view.go) 의 구분마다 선) + 국제 (손님 = 손님 화면의 것만)
func (d *daemon) webTimeline(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	rg := tlRanges[0]
	for _, x := range tlRanges {
		if x.Name == q.Get("r") {
			rg = x
		}
	}
	n := int(rg.Span / rg.Step)
	now := time.Now()
	end := now.Truncate(rg.Step).Add(rg.Step) // 지금 칸까지
	if s, err := strconv.ParseInt(q.Get("end"), 10, 64); err == nil && time.Unix(s, 0).Before(end) {
		end = time.Unix(s, 0).Truncate(rg.Step)
	}
	start := end.Add(-rg.Span)
	view := d.viewOf(r)
	self := func(rname string, e time.Time) string {
		return "/timeline?r=" + rname + "&end=" + strconv.FormatInt(e.Unix(), 10)
	}
	base := self(rg.Name, end)
	data := map[string]any{"Title": tr(lang, "tl_title"), "From": start.Local().Format("2006-01-02 15:04"), "To": end.Local().Format("2006-01-02 15:04"),
		"Step": durSpan(rg.Step, lang), "Prev": self(rg.Name, end.Add(-rg.Span))}
	if last := now.Truncate(rg.Step).Add(rg.Step); end.Before(last) { // 지난 기간을 보는 중 = 뒤 / 지금 단추
		next := end.Add(rg.Span)
		if next.After(last) {
			next = last
		}
		data["Next"], data["NowLink"] = self(rg.Name, next), "/timeline?r="+rg.Name
	}
	var tabs []tlTab
	for _, x := range tlRanges {
		tabs = append(tabs, tlTab{x.Name, "/timeline?r=" + x.Name, x.Name == rg.Name})
	}
	data["Tabs"], data["Ticks"] = tabs, tlTicks(start, rg.Span)
	res := d.tlCount(r.Context(), start, rg.Step, n)
	if res == nil {
		data["Err"] = tr(lang, "no_db")
		d.render(w, r, "timeline", "tl", data)
		return
	}
	if res.err != nil {
		data["Err"] = "DB : " + res.err.Error()
	}
	data["Partial"], data["Rows"] = res.partial, res.rows
	// 고른 칸
	selKey, sel := q.Get("k"), -1
	if t, err := strconv.ParseInt(q.Get("t"), 10, 64); err == nil {
		if i := int(time.Unix(t, 0).Sub(start) / rg.Step); i >= 0 && i < n && !time.Unix(t, 0).Before(start) {
			sel = i
		}
	}
	// 그래프 = 국내 (화면의 구분마다 선) + 국제 (선 하나)
	cnt := func(key string) []int {
		if c := res.counts[key]; c != nil {
			return c
		}
		return make([]int, n)
	}
	onOf := func(key string) int {
		if key == selKey {
			return sel
		}
		return -1
	}
	var charts []tlChart
	var cats []any // 국내 목록의 구분 (화면의 것만 = 손님도)
	var lines []tlLine
	var cs [][]int
	for i, nv := range d.navOf(view, lang) {
		key := strconv.Itoa(nv.Category)
		lines = append(lines, tlLine{Name: nv.Name, Link: "/watch?cat=" + key + "&v=all", Color: i%tlColors + 1}) // 구분이 8 개를 넘으면 색이 되풀이됨 (운영 6 개)
		cs = append(cs, cnt(key))
		cats = append(cats, nv.Category)
	}
	if len(lines) > 0 {
		charts = append(charts, tlChartOf("dom", tr(lang, "tl_dom"), lines, cs, start, rg.Step, base+"&k=dom", onOf("dom")))
	}
	if view == nil || view.World {
		charts = append(charts, tlChartOf("world", tr(lang, "nav_world"), []tlLine{{Name: tr(lang, "nav_world"), Link: "/suspects?v=all", Color: 1}},
			[][]int{cnt("world")}, start, rg.Step, base+"&k=world", onOf("world")))
	}
	for i := range charts {
		charts[i].Ticks = data["Ticks"].([]tlTick)
	}
	data["Charts"] = charts
	// 고른 칸의 목록 (그 칸 동안 한 번이라도 열려 있던 묶음)
	if sel >= 0 && d.dbw() != nil && ((selKey == "dom" && len(cats) > 0) || (selKey == "world" && (view == nil || view.World))) {
		t0 := start.Add(rg.Step * time.Duration(sel))
		t1 := t0.Add(rg.Step)
		kind, where, args, name := "alert", "watch = 1 AND white = 0 AND watch_category IN ("+inList(len(cats))+")", cats, tr(lang, "tl_kr")
		if selKey == "world" {
			kind, where, args, name = "world", "watch = 0 AND level IN ('high', 'mid')"+d.wkSQL(), nil, tr(lang, "nav_world") // 그래프와 같게 Well Known 뺌
		}
		where, args = where+" AND time_first < ? AND (time_end > ? OR time_end IS NULL)", append(args, t1.UTC(), t0.UTC())
		lbase := base + "&k=" + selKey + "&t=" + strconv.FormatInt(t0.Unix(), 10)
		page, _ := strconv.Atoi(q.Get("p"))
		t, err := d.eventGroups(r.Context(), lang, kind, where, args, page, lbase, "")
		if err != nil {
			data["Err"] = "DB : " + err.Error()
		}
		t.PKey = "p" // 국제 (world) 도 이 화면에서는 p
		t.histPage(page, lbase)
		t.Title, t.Icon, t.Kind = fmt.Sprintf(tr(lang, "tl_open_at"), name, tlSpan(t0, rg.Step)), "clock", kind
		data["Table"] = t
	}
	d.render(w, r, "timeline", "tl", data)
}
