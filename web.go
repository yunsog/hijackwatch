// SPDX-License-Identifier: Apache-2.0

package main

// web.go : 웹 화면 (상주 모드, API 와 같은 [http] listen / allow). 바깥 파일 없음. JavaScript 는 응급 조치 "복사" 버튼 하나 (webtmpl.go foot).
//
//   GET /                               대시보드 : 상태 띠 + 구분 별 줄 (진행 중 경보 타일) + 시스템 상태 (60 초마다 새로 고침)
//   GET /watch?cat=N&v=4|6&pr=P&p=N      감시 대역 경보 (기존 nms hijacka.cgi 의 구분별 목록과 같은 꼴) + 예외 (white). pr = 그 prefix 만
//   GET /suspects?v=4|6&s=..&d=1&p=N&wp=N  국제 = 감시 대역 밖 의심 묶음 ((prefix, origin)) : event_level 이상 표 (p) + 오래된 RPKI Invalid 표 (wp)
//   GET /check?prefix=P&origin=AS       (prefix, origin) 하나 조회
// 구분 (category : 회사 / 망 ..) 이름 = 설정 [http] category.<n> (왼쪽 메뉴도 이 순서). 예전 주소의 lv= 도 받음. 표는 한 페이지 webPage 줄.
// 모양은 nms 화면과 같은 말씨 (색 / 카드 / 상태 띠 / 타일) 로 새로 씀 (nms 코드는 쓰지 않음).

import (
	"cmp"
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	webPage  = 100 // 한 페이지 줄 수 (기존 화면과 같음)
	webTiles = 40  // 대시보드 구분 한 줄의 타일 상한 (넘으면 "외 N 개")
)

// webRow : 경보 표 한 줄 (감시 대역 건)
type webRow struct {
	Prefix, Origin, Router, Peer, PeerAS, Path string
	WPrefix, WAS, WDescr                       string
	Score                                      int
	Level                                      string
	Reasons                                    []string
	RScore                                     string // 근거마다 점수 (Event.RScore, DB 이력 = "")
	First, Last                                string
	Dur                                        string // 기간 (지금 - 발생, 진행 중인 건)
	End, Why                                   string // 이력 : 닫힌 시각 / 이유
	OriginName, PeerName                       string // AS 짧은 이름
	OriginNum                                  uint32
	Cat                                        int  // 집중 감시 대역 구분 (prefix 화면 링크)
	NoW                                        bool // 감시 대역 칸 없음 (종료된 하이제킹 = 감시 대역 밖, 11-27 사용자)
	Watch                                      bool // 집중 감시 대역 건 (경로 조회 화면 : 밖 건은 링크를 /check 로)
	White                                      bool // 예외 (prefix 화면)
}

// webTable : 페이지로 자른 표
type webTable struct {
	Title, Icon, Kind string // Kind = 카드 색 (bad / white)
	Total             int
	Rows              []webRow
	Page, Pages       int
	Prev, Next        string // 앞 / 뒤 페이지 주소 ("" = 없음)
	PKey              string // 주소에서 페이지 값 이름 (p / wp, 페이지 번호 칸이 씀. "" = p)
}

// webTile : 대시보드 타일 하나 = (prefix, origin) 묶음
type webTile struct {
	Href, Prefix, Len, Origin, Sub string
	Score                          int
	Level                          string
	Alarms                         int    // 이 (prefix, origin) 의 경보 (router, peer) 수
	first, last                    string // 가장 늦은 발생 (정렬) / 최근 update (BMP 시각 글)
}

// webCatRow : 대시보드 구분 한 줄 (IPv4 + IPv6)
type webCatRow struct {
	Category     int
	Name         string
	Link         string // 제목 / "외 N 개" 링크 (구분 = /watch, 국제 = /suspects)
	World        bool   // 국제 (집중 감시 대역 외 [judge] event_level 이상, 11-27 운영 = high 만)
	Key          string // 스피커 선택 열쇠 (구분 번호, 국제 = world)
	Count, White int    // 진행 중 하이재킹 (prefix, origin) 묶음 수 / 예외 (prefix, origin) 묶음 수 (11-28 사용자 : /watch Whitelist 표 줄 수와 같음)
	Tiles        []webTile
	More         int
	Pop          *tlChart // 마우스를 올리면 보일 최근 24 시간 그래프 (webtime.go dashPop, DB 가 없으면 nil)
}

// webNav : 왼쪽 메뉴의 구분
type webNav struct {
	Category int
	Name     string
}

func (d *daemon) webRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", d.webIndex)
	mux.HandleFunc("GET /watch", d.webWatch)
	mux.HandleFunc("GET /suspects", d.webSuspects)
	mux.HandleFunc("GET /invalid", d.webInvalid)
	mux.HandleFunc("GET /aspa", d.webAspa)
	mux.HandleFunc("GET /check", d.webCheck)
	mux.HandleFunc("GET /history", d.webHistory)
	mux.HandleFunc("POST /history", d.webHistoryPost)
	mux.HandleFunc("GET /timeline", d.webTimeline)
	mux.HandleFunc("GET /prefix", d.webPrefix)
	mux.HandleFunc("POST /prefix", d.webPrefix)
	mux.HandleFunc("GET /alarm.mp3", d.webAlarm)
	mux.HandleFunc("GET /logo.svg", webLogo)
	mux.HandleFunc("GET /favicon.svg", webLogo)
	mux.HandleFunc("GET /favicon.ico", webFavicon)
	mux.HandleFunc("GET /settings", d.webSettings)
	mux.HandleFunc("POST /settings", d.webSettings)
	mux.HandleFunc("GET /login", d.webLogin) // 로그인 (weblogin.go / webusers.go)
	mux.HandleFunc("POST /login", d.webLogin)
	mux.HandleFunc("POST /logout", d.webLogout)
	mux.HandleFunc("GET /password", d.webPassword)
	mux.HandleFunc("POST /password", d.webPassword)
	mux.HandleFunc("GET /users", d.webUsers)
	mux.HandleFunc("POST /users", d.webUsers)
}

// categoryName : 설정 이름 (English = category_en.<n> 이 있으면 그것), 이름이 없으면 "구분 n" (category_en 만 있는 구분도)
func (d *daemon) categoryName(cat int, lang string) string {
	if s := d.cfg.CategoryNames[cat]; s != "" {
		if en := d.cfg.CategoryEN[cat]; en != "" && lang == "en" {
			return en
		}
		return s
	}
	return fmt.Sprintf(tr(lang, "cat_n"), cat)
}

// navCategories : 설정에 이름이 있는 구분 (번호 순)
func (d *daemon) navCategories(lang string) []webNav {
	out := make([]webNav, 0, len(d.cfg.CategoryNames))
	for cat := range d.cfg.CategoryNames {
		out = append(out, webNav{cat, d.categoryName(cat, lang)})
	}
	slices.SortFunc(out, func(a, b webNav) int { return cmp.Compare(a.Category, b.Category) })
	return out
}

// tileAgg : 타일 모으기 (router 집합, peer 수)
type tileAgg struct {
	t       webTile
	routers map[string]bool
	peers   int
}

// webIndex : 대시보드
func (d *daemon) webIndex(w http.ResponseWriter, r *http.Request) {
	view, lang := d.viewOf(r), d.lang(r) // 화면 (view.go) : 구분 줄 / 상태 띠 건수 / 소리 기본
	rows := map[int]*webCatRow{}
	for _, n := range d.navCategories(lang) {
		rows[n.Category] = &webCatRow{Category: n.Category}
	}
	aggs := map[int]map[prefixKeyO]*tileAgg{}
	whites := map[int]map[prefixKeyO]bool{} // 구분 -> 예외 (prefix, origin) 묶음
	d.mu.Lock()
	st, open := d.statNow(), d.es.Len()
	nv, _ := d.j.rpki.Counts()
	var ni int
	if d.j.irr != nil {
		ni = d.j.irr.Len()
	}
	world := &webCatRow{Category: worldKey, Name: tr(lang, "nav_world"), Link: "/suspects?v=all", World: true}
	for _, e := range d.es.open {
		if !e.Watch {
			if (e.Level == "high" || e.Level == "mid") && !d.wellKnown(e.Origin, e.Reasons) { // Well Known 은 수량 / 타일에서 뺌
				d.addTile(aggs, worldKey, e, "/check?prefix="+e.Prefix.String()+"&origin=AS"+strconv.FormatUint(uint64(e.Origin), 10))
			}
			continue
		}
		row := rows[e.WatchCategory]
		if row == nil {
			row = &webCatRow{Category: e.WatchCategory}
			rows[e.WatchCategory] = row
		}
		if e.White {
			if whites[e.WatchCategory] == nil {
				whites[e.WatchCategory] = map[prefixKeyO]bool{}
			}
			whites[e.WatchCategory][prefixKeyO{e.Prefix, e.Origin}] = true
			continue
		}
		d.addTile(aggs, e.WatchCategory, e, "/prefix?cat="+strconv.Itoa(e.WatchCategory)+"&pr="+e.Prefix.String()+"&as="+strconv.FormatUint(uint64(e.Origin), 10))
	}
	d.mu.Unlock()
	for cat, ps := range whites {
		rows[cat].White = len(ps)
	}
	rows[worldKey] = world

	list := make([]webCatRow, 0, len(rows))
	total, names := 0, []string{}
	for _, row := range rows {
		if !row.World {
			row.Name, row.Link = d.categoryName(row.Category, lang), "/watch?cat="+strconv.Itoa(row.Category)+"&v=all"
		}
		row.Count = len(aggs[row.Category]) // 건수 = (prefix, origin) 묶음 수 (11-26 사용자 : BGP 경로 수가 아님)
		for _, a := range aggs[row.Category] {
			a.t.Sub = fmt.Sprintf(tr(lang, "d_tile_sub"), len(a.routers), a.peers)
			a.t.Alarms = a.peers
			row.Tiles = append(row.Tiles, a.t)
		}
		slices.SortFunc(row.Tiles, func(a, b webTile) int {
			return cmp.Or(cmp.Compare(b.first, a.first), cmp.Compare(b.last, a.last), cmp.Compare(a.Prefix, b.Prefix)) // 최근 발생부터 (11-25 사용자)
		})
		if len(row.Tiles) > webTiles {
			row.More, row.Tiles = len(row.Tiles)-webTiles, row.Tiles[:webTiles]
		}
		list = append(list, *row)
	}
	slices.SortFunc(list, func(a, b webCatRow) int {
		return cmp.Or(cmp.Compare(boolInt(a.World), boolInt(b.World)), cmp.Compare(a.Category, b.Category))
	}) // 국제는 맨 아래
	if view != nil {
		list = viewRows(list, view)
	}
	for i := range list {
		list[i].Key = strconv.Itoa(list[i].Category)
		if list[i].World {
			list[i].Key = "world"
		}
	}
	d.dashPop(r.Context(), list, view, lang)
	for _, row := range list {
		if row.Count > 0 {
			total += row.Count
			names = append(names, row.Name+" "+strconv.Itoa(row.Count))
		}
	}
	d.render(w, r, "index", "dash", map[string]any{
		"Title": tr(lang, "d_title"), "Refresh": 60,
		"Total": total, "Names": strings.Join(names, ", "), "Rows": list, "Stale": staleText(st, time.Now(), lang),
		"St": st, "Open": open, "VRPs": nv, "IRR": ni, "MailOn": d.cfg.Mail.Enable, "SpkDefault": d.spkDefault(view), "SpkKey": d.spkKey(view), "Embeds": d.embedsFor(r),
		"AlarmText": d.cfg.AlarmText, "Mp3": d.alarmSrc(),
	})
}

// spkDefault : 브라우저에서 스피커를 고르기 전의 기본 = [http] alarm_categories ("1,4").
// 구분이 정해진 사람 (Guest / Operator) = 그 화면의 첫 줄 (11-26 : 화면마다 첫 구분이 기본)
func (d *daemon) spkDefault(v *ViewDef) string {
	if v != nil {
		if len(v.Cats) > 0 {
			return strconv.Itoa(v.Cats[0])
		}
		return "world"
	}
	var out []string
	for c, on := range d.cfg.AlarmCategories {
		if on && c == worldKey {
			out = append(out, "world")
		} else if on {
			out = append(out, strconv.Itoa(c))
		}
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// worldKey : 대시보드 국제 줄의 열쇠 (구분 번호와 겹치지 않게)
const worldKey = -1

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// prefixKeyO : 타일 열쇠 (prefix, origin)
type prefixKeyO struct {
	p  netip.Prefix
	as uint32
}

// addTile : 건 하나를 key (구분, 국제 = worldKey) 의 타일에 더함 (잠금 안). href = 타일을 누르면 갈 곳
func (d *daemon) addTile(aggs map[int]map[prefixKeyO]*tileAgg, key int, e *Event, href string) {
	m := aggs[key]
	if m == nil {
		m = map[prefixKeyO]*tileAgg{}
		aggs[key] = m
	}
	k := prefixKeyO{e.Prefix, e.Origin}
	a := m[k]
	if a == nil {
		addr, _, _ := strings.Cut(e.Prefix.String(), "/")
		a = &tileAgg{t: webTile{Href: href, Prefix: addr, Len: "/" + strconv.Itoa(e.Prefix.Bits()), Origin: asText(e.Origin)}, routers: map[string]bool{}}
		m[k] = a
	}
	a.routers[d.routerName(e.Router)] = true
	a.peers++
	if e.Score > a.t.Score {
		a.t.Score, a.t.Level = e.Score, e.Level
	}
	a.t.first, a.t.last = max(a.t.first, e.First), max(a.t.last, e.Last)
}

// routerName : router init 의 sysName (없으면 주소). 잠금 안
func (d *daemon) routerName(a netip.Addr) string {
	if s := d.routerNames[a]; s != "" {
		return s
	}
	return a.String()
}

// webAlert : 알림 띠 하나
type webAlert struct{ Kind, Text string }

// staleText : 참고 자료가 오래되면 알림 (plan 7)
func staleText(st daemonStat, now time.Time, lang string) []webAlert {
	var out []webAlert
	if !st.FeedUp {
		out = append(out, webAlert{"bad", tr(lang, "st_feed") + st.FeedErr})
	} else if st.Snapshot {
		out = append(out, webAlert{"warn", fmt.Sprintf(tr(lang, "st_snap"), commaInt(st.SnapshotLines))})
	}
	if now.Sub(st.RPKIOK) > 30*time.Minute {
		out = append(out, webAlert{"warn", tr(lang, "st_rpki") + st.RPKIErr})
	}
	if now.Sub(st.IRROK) > 48*time.Hour {
		out = append(out, webAlert{"warn", tr(lang, "st_irr") + st.IRRErr})
	}
	return out
}

// autoRefresh : /watch, /suspects 자동 새로 고침 주기 (초, 11-27 사용자 : 1 분. 화면 단추로 켬 / 끔 = 브라우저 hw-auto)
const autoRefresh = 60

// verParam : 주소의 v -> (4 / 6 / 0 = 둘 다, 화면 글, 주소 값). v=all = IPv4 + IPv6 합쳐 보기 (11-27 사용자, /watch /suspects /invalid), 그 밖 = IPv4
func verParam(q url.Values) (fam int, ver, vs string) {
	switch q.Get("v") {
	case "6":
		return 6, "IPv6", "6"
	case "all":
		return 0, "IPv4 + IPv6", "all"
	}
	return 4, "IPv4", "4"
}

// famOK : prefix 가 고른 주소 체계인지 (fam 0 = 둘 다)
func famOK(p netip.Prefix, fam int) bool {
	return fam == 0 || (fam == 6) == p.Addr().Is6()
}

// webWatch : 감시 대역 경보 (구분, IPv4 / IPv6 / 합쳐 = v=all) = 페이지 p, 예외 (white) = 페이지 wp. 한 줄 = (prefix, origin) 묶음
// (11-26 사용자 : 국제 화면과 같은 꼴, 감시 칸 3 개만 더). 거르기 : pr = 그 prefix 만, as = 그 origin AS 만 (기존 ASInfo).
// 정렬 : s = 칸, d = 1 내림 (헤더를 누르면, 기본 발생 내림). 잠금 안에서는 묶기 + 정렬 + 보일 페이지의 줄만 만듦 (예외가 10 만 건을 넘음)
func (d *daemon) webWatch(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	cat := catParam(q)
	fam, ver, vs := verParam(q)
	pr, _ := netip.ParsePrefix(q.Get("pr"))
	as, asErr := parseASText(q.Get("as"))
	byAS := q.Get("as") != "" && asErr == nil
	sortKey, desc := q.Get("s"), q.Get("d") == "1"
	if _, ok := watchSorts[sortKey]; !ok {
		sortKey, desc = "first", true // 막 생긴 것부터
	}
	filt := "/watch?cat=" + strconv.Itoa(cat) + "&v=" + vs
	if pr.IsValid() {
		filt += "&pr=" + pr.String()
	}
	if byAS {
		filt += "&as=" + strconv.FormatUint(uint64(as), 10)
	}
	base := filt + "&s=" + sortKey + "&d=" + map[bool]string{false: "0", true: "1"}[desc]
	var hij, white []*Event
	d.mu.Lock()
	for _, e := range d.es.open {
		if !e.Watch || e.WatchCategory != cat || !famOK(e.Prefix, fam) || (pr.IsValid() && e.Prefix != pr) || (byAS && e.Origin != as) {
			continue
		}
		if e.White {
			white = append(white, e)
		} else {
			hij = append(hij, e)
		}
	}
	heads := headsOf(watchHeads, watchSorts, filt, sortKey, desc)
	t1 := susTable{Title: tr(lang, "t_hijack"), Icon: "alert", Kind: "bad", PKey: "p", Heads: heads}
	t2 := susTable{Title: tr(lang, "t_white_now"), Icon: "shield", Kind: "white", PKey: "wp", Heads: heads} // 11-28 사용자 : 전 "예외 (White List) 로 처리된 BGP 정보"
	d.groupTable(&t1, hij, q.Get("p"), base, q.Get("wp"), "wp", sortKey, desc, lang)
	d.groupTable(&t2, white, q.Get("wp"), base, q.Get("p"), "p", sortKey, desc, lang)
	d.mu.Unlock()
	title := fmt.Sprintf(tr(lang, "w_title"), d.categoryName(cat, lang), ver)
	filter := ""
	switch {
	case pr.IsValid():
		filter = "prefix " + pr.String()
	case byAS:
		filter = asText(as) + " (origin)"
		title += " " + asText(as)
		t1.Title, t2.Title = fmt.Sprintf(tr(lang, "pl_title"), asText(as)), fmt.Sprintf(tr(lang, "t_white_now_as"), asText(as))
	}
	d.render(w, r, "watch", "w"+strconv.Itoa(cat)+"-"+vs, map[string]any{
		"Title": title, "Auto": autoRefresh,
		"Cat": cat, "V": vs, "Filter": filter, "Tables": []susTable{t1, t2},
	})
}

// webHead : 표 헤더 (정렬 링크). Name / Title = 사전 키 (i18n.go, 틀의 sorthead 가 T 로 바꿈)
type webHead struct {
	Name, Href, Title string // Title = 마우스를 대면 보일 글 (없으면 "")
	On, Desc          bool
}

// headsOf : 표 헤더 줄. defs = (정렬 열쇠, 이름), sorts = 정렬되는 열쇠 -> 처음 누를 때 내림차순인지 (없는 열쇠 = 링크 없음),
// filt = 정렬 값 앞의 주소 (/watch?cat=1&v=4 ..)
func headsOf(defs [][2]string, sorts map[string]bool, filt, sortKey string, desc bool) []webHead {
	return headsKey(defs, sorts, filt, "s", "d", sortKey, desc)
}

// headsKey : headsOf 와 같되 주소의 정렬 열쇠 이름이 sk / dk (한 화면에 정렬 표가 둘일 때 아래 표 = ws / wd)
func headsKey(defs [][2]string, sorts map[string]bool, filt, sk, dk, sortKey string, desc bool) []webHead {
	heads := make([]webHead, 0, len(defs))
	for _, h := range defs {
		hd := webHead{Name: h[1]}
		if nd, ok := sorts[h[0]]; ok { // nd = 칸의 기본 방향, 지금 정렬한 칸이면 뒤집음
			if h[0] == sortKey {
				nd = !desc
				hd.On, hd.Desc = true, desc
			}
			hd.Href = filt + "&" + sk + "=" + h[0] + "&" + dk + "=" + map[bool]string{false: "0", true: "1"}[nd]
		}
		heads = append(heads, hd)
	}
	return heads
}

// watchHeads : 감시 대역 화면 표 헤더 (정렬 열쇠, 이름). 열쇠가 비면 정렬 없음. 국제 화면 (susHeads) + 감시 칸 3 개 (11-27 사용자 : 모든 화면 점수 칸 뺌)
var watchHeads = [][2]string{{"prefix", "h_prefix"}, {"origin", "h_origin"}, {"", "h_org"}, {"", "routers"}, {"peers", "peers"},
	{"", "path_ex"}, {"wprefix", "w_prefix"}, {"was", "w_as"}, {"descr", "name"}, {"first", "started"}, {"dur", "period"}, {"", "reasons"}}

// watchSorts : 정렬 열쇠 -> 처음 누를 때 내림차순인지
var watchSorts = map[string]bool{"prefix": false, "origin": false, "peers": true, "wprefix": false, "was": false, "descr": false,
	"first": true, "dur": true}

// groupTable : 건들 -> (prefix, origin) 묶음 -> 정렬 (같으면 groupEvents 순서) -> 페이지 줄. 잠금 안에서 부름
func (d *daemon) groupTable(t *susTable, evs []*Event, ps, base, other, otherKey, sortKey string, desc bool, lang string) {
	list := groupEvents(slices.Values(evs))
	slices.SortStableFunc(list, func(a, b *Suspect) int {
		c := suspectCmp(sortKey, a, b)
		if desc {
			c = -c
		}
		return c
	})
	from, to := t.susPage(len(list), ps, base, other, otherKey)
	now := time.Now()
	for _, s := range list[from:to] {
		t.Rows = append(t.Rows, d.susRowOf(s, now, lang))
	}
}

// durText : BMP 시각 (UTC 글) 부터 now 까지 "02:11:05" / "3 일 04:12:30"
func durText(first string, now time.Time, lang string) string {
	t, err := time.Parse(bmpTime, first)
	if err != nil {
		return ""
	}
	return durSpan(now.Sub(t), lang)
}

// durSpan : 시간 길이 -> 시간 형식 "시:분:초", 하루 넘으면 "3 일 04:12:30" (English "3 d 04:12:30") (음수 = 00:00:00, 11-27 사용자)
func durSpan(d time.Duration, lang string) string {
	s := int(max(d, 0) / time.Second)
	hms := fmt.Sprintf("%02d:%02d:%02d", s/3600%24, s/60%60, s%60)
	if s < 24*3600 {
		return hms
	}
	return fmt.Sprintf(tr(lang, "dur_days"), s/(24*3600), hms)
}

// victimMax : 피해 AS 칸에 보일 AS 상한 (넘으면 "외 N")
const victimMax = 3

// newOriginRest : New Origin 근거 글 -> "다른 origin 목록. ASm ..." 부분 (영어 글, 옛 한국어 글도 받음). New Origin 이 아니면 false
func newOriginRest(t string) (string, bool) {
	if _, rest, ok := strings.Cut(t, "다른 origin : "); ok { // 옛 한국어 글
		return rest, strings.Contains(rest, "는 새 origin") || strings.HasSuffix(rest, "는 처음")
	}
	_, rest, ok := strings.Cut(t, "BGP history: other origins in the last ")
	_, rest, ok2 := strings.Cut(rest, " days: ")
	return rest, ok && ok2 && (strings.Contains(rest, " is a new origin") || strings.HasSuffix(rest, " is new"))
}

// victimList : 피해 AS = New Origin 근거 글 "다른 origin : P ASn, ... . ASm 는 새 origin / 처음" 의 AS 들 ("AS123", 겹침 빼고 긴 prefix 의 것 먼저).
// 덮는 이력에 있던 다른 origin = 원래 주인으로 봄 (11-27 사용자). New Origin 이 아니면 nil
func victimList(reasons []string) []string {
	for _, t := range reasons {
		rest, ok := newOriginRest(t)
		if !ok {
			continue // RPKI valid 라 새 origin 아님 글 등
		}
		list, _, _ := strings.Cut(rest, ". AS")
		var out []string
		fs := strings.Fields(list)
		slices.Reverse(fs) // 글은 짧은 (덮는) prefix 부터 = 뒤집어 가장 가까운 주인 먼저
		for _, f := range fs {
			f = strings.TrimSuffix(f, ",")
			if strings.HasPrefix(f, "AS") && !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// victimAS : 피해 AS 칸 글 (victimMax 넘으면 "외 N", 없으면 "-")
func victimAS(reasons []string, lang string) string {
	out := victimList(reasons)
	if len(out) > victimMax {
		return fmt.Sprintf(tr(lang, "victim_more"), strings.Join(out[:victimMax], ", "), len(out)-victimMax)
	}
	if len(out) > 0 {
		return strings.Join(out, ", ")
	}
	return "-"
}

// wkSQL : DB event 행에서 Well Known 하이제킹을 빼는 조건 (" AND NOT (...)", 설정이 없으면 "").
// 과거 수량 (발생 추이) 용 = wellKnown 과 같은 기준을 근거 글 (reasons, 줄 = \n) 정규식으로 :
// "BGP history: other origins in the last N days: .. AS<피해>( ..|, ..). AS<origin> is a new origin / is new" (옛 한국어 글 "다른 origin : .. 는 새 origin / 처음" 도, 피해 AS 가 New Origin 의 다른 origin 목록에 있음).
// 값은 설정의 숫자뿐이라 글에 바로 넣음. 국제 (watch = 0) 행만 뺌 (화면과 같음)
func (d *daemon) wkSQL() string {
	if len(d.cfg.WellKnown) == 0 {
		return ""
	}
	var ors []string
	for p := range d.cfg.WellKnown {
		o, v := strconv.FormatUint(uint64(p.Origin), 10), strconv.FormatUint(uint64(p.Victim), 10)
		ors = append(ors, "(watch = 0 AND origin = "+o+" AND reasons REGEXP '(다른 origin : [^\\\\n]* AS"+v+"([ ,(][^\\\\n]*)?[.] AS"+o+" 는 (새 origin|처음))|(other origins in the last [0-9]+ days: [^\\\\n]* AS"+v+"([ ,(][^\\\\n]*)?[.] AS"+o+" is (a new origin|new)([^a-z]|$))')")
	}
	slices.Sort(ors) // 같은 설정 = 같은 질의
	return " AND NOT (" + strings.Join(ors, " OR ") + ")"
}

// wellKnown : [judge] well_known 의 (origin, 피해 AS) 쌍에 드는지 (피해 AS 가 여럿이면 하나라도, 12-01 사용자)
func (d *daemon) wellKnown(origin uint32, reasons []string) bool {
	if len(d.cfg.WellKnown) == 0 {
		return false
	}
	for _, v := range victimList(reasons) {
		if a, err := parseASText(v); err == nil && d.cfg.WellKnown[wkPair{origin, a}] {
			return true
		}
	}
	return false
}

func asText(as uint32) string { return "AS" + strconv.FormatUint(uint64(as), 10) }

// susRow : 집중 감시 대역 외 표 한 줄 = (prefix, origin) 묶음. 세 탭 (high / mid / old) 이 같은 꼴
type susRow struct {
	Prefix, Origin, OriginName string
	Score                      int
	Level                      string
	Routers                    string // 라우터 수 (old = 지금 경로표 cur 에서, 없으면 "-")
	Peers                      int
	Path                       string // 점수가 가장 높은 건의 AS_PATH (old = "-")
	First, Dur                 string // 발생 / 기간 (= BGP 테이블에 있던 시간)
	Last                       string // 최근 update (기간 칸 title, old = "")
	Reasons                    []string
	RScore                     string // 근거마다 점수 (Event.RScore 꼴)

	// 집중 감시 대역 화면 (/watch) : 감시 칸 3 개 + 링크 (prefix 화면 / 같은 origin 목록)
	WCols                bool
	WPrefix, WAS, WDescr string
	Cat                  int
	OriginNum            uint32
}

// susRowOf : 묶음 -> 표 줄. 잠금 안에서 부름 (AS 이름 표, 근거 글 목록은 복사 = 감시 목록을 바꾸면 건의 글이 그 자리에서 바뀜)
func (d *daemon) susRowOf(s *Suspect, now time.Time, lang string) susRow {
	r := susRow{Prefix: s.Prefix.String(), Origin: asText(s.Origin), OriginName: d.asn.Short(s.Origin), OriginNum: s.Origin,
		Score: s.Score, Level: s.Level, Routers: strconv.Itoa(s.Routers), Peers: s.Peers, Path: strings.TrimSpace(s.Path),
		First: localTime(s.First), Dur: durText(s.First, now, lang), Last: localTime(s.Last), Reasons: slices.Clone(s.Reasons), RScore: s.RScore}
	if s.Watch {
		r.WCols, r.Cat = true, s.WatchCategory
		r.WPrefix, r.WAS, r.WDescr = s.WatchPrefix.String(), asText(s.WatchAS), s.WatchDescr
	}
	return r
}

// susHeads : 집중 감시 대역 외 표 헤더 (정렬 열쇠, 이름). 11-25 사용자 : "마지막" 칸은 Withdraw 로 오해해 빼고 기간 (11-27 지속 -> 기간)
var susHeads = [][2]string{{"prefix", "h_prefix"}, {"origin", "h_origin"}, {"", "h_org"}, {"", "routers"}, {"peers", "peers"},
	{"", "path_ex"}, {"first", "started"}, {"dur", "period"}, {"", "victim"}, {"", "reasons"}}

// susSorts : 정렬 열쇠 -> 처음 누를 때 내림차순인지 (11-27 사용자 : 모든 화면 점수 칸 뺌 = score 정렬 없음, /invalid 도 같이 씀)
var susSorts = map[string]bool{"prefix": false, "origin": false, "peers": true, "first": true, "dur": true}

// closedHeads : 국제 화면 아래 종료된 하이제킹 표 헤더 (webtmpl.go hghead "world" 에서 점수 칸 뺀 것, 11-27 사용자 : 정렬, 점수 뺌)
var closedHeads = [][2]string{{"prefix", "h_prefix"}, {"origin", "h_origin"}, {"", "h_org"}, {"routers", "routers"}, {"peers", "peers"},
	{"", "path_ex"}, {"first", "started"}, {"end", "ended"}, {"dur", "period"}, {"", "victim"}, {"why", "end_why"}, {"", "reasons"}}

// closedSorts : 종료된 하이제킹 표 정렬 열쇠 -> 처음 누를 때 내림차순인지
var closedSorts = map[string]bool{"prefix": false, "origin": false, "routers": true, "peers": true,
	"first": true, "end": true, "dur": true, "why": false}

// closedOrder : 정렬 열쇠 -> 묶음 (GROUP BY prefix, origin, episode) 의 SQL 식
var closedOrder = map[string]string{
	"prefix":  "INET6_ATON(SUBSTRING_INDEX(prefix, '/', 1)) %s, MIN(plen) %s",
	"origin":  "origin %s",
	"routers": "COUNT(DISTINCT router) %s",
	"peers":   "COUNT(DISTINCT router, peer) %s",
	"first":   "MIN(time_first) %s",
	"end":     "MAX(time_end) %s",
	"dur":     "TIMESTAMPDIFF(MICROSECOND, MIN(time_first), MAX(time_end)) %s",
	"why":     "GROUP_CONCAT(DISTINCT end_why ORDER BY end_why) %s",
}

// closedSQL : 정렬 열쇠 + 방향 -> ORDER BY 글 (열쇠는 closedOrder 안의 것만 = 사용자 글이 SQL 에 들어가지 않음)
func closedSQL(key string, desc bool) string {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return strings.ReplaceAll(closedOrder[key], "%s", dir)
}

// suspectCmp : 묶음 정렬 열쇠의 비교 (오름차순)
func suspectCmp(key string, a, b *Suspect) int {
	switch key {
	case "prefix":
		return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()))
	case "origin":
		return cmp.Compare(a.Origin, b.Origin)
	case "peers":
		return cmp.Compare(a.Peers, b.Peers)
	case "first":
		return cmp.Compare(a.First, b.First)
	case "dur": // 오래 이어진 것 = 발생이 이른 것
		return cmp.Compare(b.First, a.First)
	case "wprefix":
		return cmp.Or(a.WatchPrefix.Addr().Compare(b.WatchPrefix.Addr()), cmp.Compare(a.WatchPrefix.Bits(), b.WatchPrefix.Bits()))
	case "was":
		return cmp.Compare(a.WatchAS, b.WatchAS)
	case "descr":
		return cmp.Compare(a.WatchDescr, b.WatchDescr)
	}
	return cmp.Compare(a.Score, b.Score) // score
}

// susTable : 국제 화면의 표 하나 (/watch 의 webTable 꼴 + 표마다 헤더)
type susTable struct {
	Title, Icon, Kind string // Kind = 카드 색 (bad / white)
	Total             int
	Rows              []susRow
	Heads             []webHead
	Page, Pages       int
	Prev, Next        string
	PKey              string // 주소에서 페이지 값 이름 (p / wp)
	Old               bool   // 오래된 RPKI Invalid 표 (설명 줄 : 만든 시각 / 상한 넘은 수 / known 시간)
	Aspa              bool   // ASPA Invalid 표 (설명 줄, 상한 넘은 수 = OldOver)
	OldAt             time.Time
	OldOver           int
}

// susPage : n 줄을 페이지로 자름 (/watch pageOf 와 같은 주소 꼴 : other = 다른 표의 페이지 값을 링크에 유지).
// 돌려줌 = 보일 줄 범위
func (t *susTable) susPage(n int, ps, base, other, otherKey string) (from, to int) {
	t.Total, t.Pages = n, max(1, (n+webPage-1)/webPage)
	page, _ := strconv.Atoi(ps)
	page = min(max(page, 0), t.Pages-1)
	t.Page = page + 1
	link := func(p int) string {
		s := base + "&" + t.PKey + "=" + strconv.Itoa(p)
		if other != "" {
			s += "&" + otherKey + "=" + other
		}
		return s
	}
	if page > 0 {
		t.Prev = link(page - 1)
	}
	if page < t.Pages-1 {
		t.Next = link(page + 1)
	}
	return page * webPage, min(n, (page+1)*webPage)
}

// webSuspects : 국제 = 집중 감시 대역 밖 (/watch 화면과 같은 꼴, 11-25 사용자). v = 4 / 6 / all (합쳐 보기, 11-27).
// 표 두 개 : 하이제킹 (event_level 이상 묶음, 페이지 p) + 예외로 처리된 BGP 정보 (오래된 RPKI Invalid, oldinv.go, 페이지 wp).
// s = 정렬 열쇠 (susHeads), d = 1 내림차순, 기본 = 발생 최근 순.
// as = 그 origin AS 만 (두 표 같이, 11-26 사용자 : Origin 칸을 누르면. /watch 의 as 와 같음)
func (d *daemon) webSuspects(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	fam, ver, vs := verParam(q)
	as, asErr := parseASText(q.Get("as"))
	byAS := q.Get("as") != "" && asErr == nil
	sortKey, desc := q.Get("s"), q.Get("d") == "1"
	if _, ok := susSorts[sortKey]; !ok {
		sortKey, desc = "first", true // 최근에 생긴 것부터
	}
	wsKey, wdesc := q.Get("ws"), q.Get("wd") == "1" // 아래 종료된 하이제킹 표의 정렬 (11-27 사용자)
	if _, ok := closedOrder[wsKey]; !ok {
		wsKey, wdesc = "end", true // 최근에 닫힌 것부터
	}
	wsq := "" // 위 표 링크가 아래 표 정렬을 지킴 (고른 때만)
	if q.Get("ws") != "" {
		wsq = "&ws=" + wsKey + "&wd=" + map[bool]string{false: "0", true: "1"}[wdesc]
	}
	d.mu.Lock()
	all := d.es.Suspects()
	d.mu.Unlock()           // 묶음은 새로 만든 것 (apiSuspects 와 같음)
	var list, wk []*Suspect // wk = Well Known 하이제킹 ([judge] well_known, 12-01 사용자 : 위 표 아래 따로)
	for _, s := range all {
		if !s.Watch && (s.Level == "high" || s.Level == "mid") && famOK(s.Prefix, fam) && (!byAS || s.Origin == as) {
			if d.wellKnown(s.Origin, s.Reasons) {
				wk = append(wk, s)
			} else {
				list = append(list, s)
			}
		}
	}
	for _, l := range [][]*Suspect{list, wk} {
		slices.SortStableFunc(l, func(a, b *Suspect) int { // 같으면 Suspects() 의 순서 그대로
			c := suspectCmp(sortKey, a, b)
			if desc {
				c = -c
			}
			return c
		})
	}
	filt := "/suspects?v=" + vs
	if byAS {
		filt += "&as=" + strconv.FormatUint(uint64(as), 10)
	}
	sq := "&s=" + sortKey + "&d=" + map[bool]string{false: "0", true: "1"}[desc]
	base := filt + wsq + sq
	t1 := susTable{Title: tr(lang, "t_hijack"), Icon: "alert", Kind: "bad", PKey: "p", Heads: headsOf(susHeads, susSorts, filt+wsq, sortKey, desc)}
	from, to := t1.susPage(len(list), q.Get("p"), base, q.Get("wp"), "wp")
	t3 := susTable{Title: tr(lang, "t_wk"), Icon: "shield", Kind: "white", PKey: "kp", Heads: t1.Heads}
	kfrom, kto := t3.susPage(len(wk), q.Get("kp"), base+"&p="+q.Get("p"), q.Get("wp"), "wp")
	now := time.Now()
	d.mu.Lock() // AS 이름 표 (d.asn) 는 잠금 안에서
	for _, s := range list[from:to] {
		t1.Rows = append(t1.Rows, d.susRowOf(s, now, lang))
	}
	for _, s := range wk[kfrom:kto] {
		t3.Rows = append(t3.Rows, d.susRowOf(s, now, lang))
	}
	d.mu.Unlock()
	title, filter := fmt.Sprintf(tr(lang, "s_title"), ver), ""
	if byAS {
		filter = asText(as) + " (origin)"
		title += " " + asText(as)
		t1.Title = fmt.Sprintf(tr(lang, "t_hijack_as"), asText(as))
		t3.Title = fmt.Sprintf(tr(lang, "t_wk_as"), asText(as))
	}
	tables := []susTable{t1}
	if len(d.cfg.WellKnown) > 0 { // 설정이 없으면 표도 없음
		tables = append(tables, t3)
	}
	data := map[string]any{"Title": title, "Auto": autoRefresh, "V": vs, "Filter": filter, "Tables": tables}
	// 11-27 사용자 : 닫힌 국제 의심 (감시 대역 밖 닫힌 건 = 하이제킹 의심 발생 이력, DB [db] keep 동안) 을 이 화면 아래 표로
	if d.dbw() != nil {
		where, args := "watch = 0 AND time_end IS NOT NULL", []any(nil)
		if fam != 0 {
			where, args = where+" AND family = ?", append(args, fam)
		}
		if byAS {
			where, args = where+" AND origin = ?", append(args, as)
		}
		wp, _ := strconv.Atoi(q.Get("wp"))
		wfilt := filt + sq + "&p=" + q.Get("p") // 아래 표 링크가 위 표 정렬 / 페이지를 지킴
		t2, err := d.eventGroups(r.Context(), lang, "world", where, args, wp, wfilt+wsq, closedSQL(wsKey, wdesc))
		if err != nil {
			data["ClosedErr"] = "DB : " + err.Error()
		}
		t2.Title, t2.Icon, t2.Kind = tr(lang, "t_ended"), "clock", "world" // 11-27 사용자 : 제목, 감시 대역 칸 없음
		t2.Heads = headsKey(closedHeads, closedSorts, wfilt, "ws", "wd", wsKey, wdesc)
		t2.Heads[8].Title = "period_t" // 기간 (hghead 와 같은 글)
		if byAS {
			t2.Title = fmt.Sprintf(tr(lang, "t_ended_as"), asText(as))
		}
		data["Closed"] = t2
	}
	data["TL"] = d.worldCharts(r.Context(), d.viewOf(r), lang) // 위의 국제 발생 추이 24 시간 / 7 일 (webtime.go)
	d.render(w, r, "suspects", "sus-"+vs, data)
}

// webInvalid : GET /invalid?v=4|6|all&as=N&s=..&d=1&p=N = RPKI Invalid 전체 (11-27 사용자 : 왼쪽 메뉴 분석 "RPKI Invalid",
// 지금 BGP 테이블의 invalid 모두 = 있던 시간 / 의심 건 여부와 상관없이, 감시 대역 안도). 목록은 시마다 (oldinv.go), 점수 / 근거는 보일 줄만 경로 조회와 같은 판정
func (d *daemon) webInvalid(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	fam, ver, vs := verParam(q)
	as, asErr := parseASText(q.Get("as"))
	byAS := q.Get("as") != "" && asErr == nil
	sortKey, desc := q.Get("s"), q.Get("d") == "1"
	if _, ok := susSorts[sortKey]; !ok {
		sortKey, desc = "first", true // 최근에 생긴 것부터
	}
	oi := d.oldInvNow()
	var rows []OldInvalid // 이 주소 체계만 (복사 = 정렬해도 됨)
	for _, o := range oi.Rows {
		if famOK(o.Prefix, fam) && (!byAS || o.Origin == as) {
			rows = append(rows, o)
		}
	}
	sortOldInvBy(rows, sortKey, desc)
	filt := "/invalid?v=" + vs
	if byAS {
		filt += "&as=" + strconv.FormatUint(uint64(as), 10)
	}
	base := filt + "&s=" + sortKey + "&d=" + map[bool]string{false: "0", true: "1"}[desc]
	t := susTable{Title: "ROV Invalid", Icon: "shield", Kind: "white", PKey: "p", Heads: headsOf(susHeads, susSorts, filt, sortKey, desc),
		Old: true, OldAt: oi.At, OldOver: oi.Over}
	from, to := t.susPage(len(rows), q.Get("p"), base, "", "wp")
	for _, o := range rows[from:to] {
		t.Rows = append(t.Rows, d.oldSusRow(o, lang)) // 잠금 밖 (checkOne 이 mu 를 잡음)
	}
	title, filter := "ROV Invalid "+ver, ""
	if byAS {
		filter = asText(as) + " (origin)"
		title += " " + asText(as)
		t.Title = fmt.Sprintf(tr(lang, "t_inv_as"), asText(as))
	}
	d.render(w, r, "invalid", "inv-"+vs, map[string]any{"Title": title, "V": vs, "Base": "/invalid", "Filter": filter, "Tables": []susTable{t}})
}

// oldSusRow : 오래된 RPKI Invalid 한 줄 -> 표 줄. 점수 / 근거는 경로 조회 (checkOne) 와 같은 판정으로 구함
// (RPKI Invalid + BGP Known .., VRP 는 근거 글에), 라우터 / peer 수는 지금 경로표 (cur). AS Path 는 이 프로그램에 없음 (-).
// 잠금 밖에서 부름 (checkOne 이 mu 를 잡음)
func (d *daemon) oldSusRow(o OldInvalid, lang string) susRow {
	v, rs := d.checkOne(o.Prefix, o.Origin)
	reasons := make([]string, len(rs))
	for i, x := range rs {
		reasons[i] = x.Text
	}
	rscore := scoreText(rs)
	routers, peers := "-", o.Peers // 지금 경로표에서 (없으면 목록을 만들 때의 peer 수)
	d.mu.Lock()
	if d.cur != nil {
		nr, np := d.cur.Holders(o.Prefix, o.Origin)
		routers, peers = strconv.Itoa(nr), np
	}
	d.mu.Unlock()
	return susRow{Prefix: o.Prefix.String(), Origin: asText(o.Origin), OriginName: o.Name, OriginNum: o.Origin, Score: v.Score, Level: v.Level(),
		Routers: routers, Peers: peers, Path: "-", First: o.First, Dur: durSpan(time.Since(time.Unix(o.Since, 0)), lang), Reasons: reasons, RScore: rscore} // 11-27 : 분까지
}

// webCheck : (prefix, origin) 조회 폼 + 결과
func (d *daemon) webCheck(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	data := map[string]any{"Title": tr(lang, "nav_check"),
		"Prefix": q.Get("prefix"), "Origin": q.Get("origin")}
	if q.Get("prefix") != "" || q.Get("origin") != "" {
		p, err1 := netip.ParsePrefix(strings.TrimSpace(q.Get("prefix")))
		as, err2 := parseASText(strings.TrimSpace(q.Get("origin")))
		if err1 != nil || err2 != nil {
			data["Err"] = tr(lang, "chk_fmt")
		} else {
			p = p.Masked()
			v, reasons := d.checkOne(p, as)
			data["Res"] = map[string]any{"Prefix": p.String(), "Origin": asText(as), "Score": v.Score, "Level": v.Level(),
				"RPKI": rovName[v.ROV], "ASPA": aspaName[v.ASPA], "IRR": v.IRR, "Reasons": reasons}
			// 그 prefix 의 건 목록 + AS Path 그래프 (prefix 화면과 같은 꼴, 11-25 사용자). 집중 감시 대역 / 밖, 모든 origin
			evs, rnames, open := d.prefixEvents(r.Context(), anyCat, p)
			d.mu.Lock()
			names := d.asn
			d.mu.Unlock()
			d.prefixRows(data, evs, rnames, names, lang)
			data["ListPrefix"], data["Open"], data["V"] = p.String(), open, map[bool]string{false: "4", true: "6"}[p.Addr().Is6()]
		}
	}
	d.render(w, r, "check", "chk", data)
}

// reasonLine : 펼친 근거 한 줄. Score = "+80" / "-60" / "0", "" = 점수 모름 (DB 이력, 11-25 전 건)
type reasonLine struct{ Text, Score string }

// reasonSet : 펼친 근거 (템플릿 rlines). Total = 점수 합 = 최종 점수 ("" = 모름, 화면에는 줄마다 점수를 보일지만 가름. 11-27 사용자 : 합계 줄 뺌)
type reasonSet struct {
	Lines []reasonLine
	Total string
}

// reasonLines : 근거 글 + 점수 글 ("80 -60 0") -> 펼친 근거. 점수 수가 글 수와 다르면 점수 없이
func reasonLines(reasons []string, rscore string) reasonSet {
	sc := strings.Fields(rscore)
	ok := len(sc) > 0 && len(sc) == len(reasons)
	out := reasonSet{Lines: make([]reasonLine, len(reasons))}
	sum := 0
	for i, t := range reasons {
		out.Lines[i].Text = t
		if !ok {
			continue
		}
		n, err := strconv.Atoi(sc[i])
		if err != nil {
			return reasonLines(reasons, "") // 이상한 점수 글 = 점수 없이
		}
		sum += n
		out.Lines[i].Score = signedText(n)
	}
	if ok {
		out.Total = strconv.Itoa(sum)
	}
	slices.SortStableFunc(out.Lines, func(a, b reasonLine) int { return reasonRank(a.Text) - reasonRank(b.Text) }) // 옛 글 (DB) 도 중요도 순
	return out
}

// reasonRank : 근거 글 -> 중요도 순서 (REG 0, BGP 1, ROV 2, ASPA 3, IRR 4, 그 밖 5, 12-03 사용자). 짧은 표시 이름의 머리로 가름
func reasonRank(text string) int {
	l := reasonTag(text).Label
	for i, head := range []string{"REG ", "BGP ", "ROV ", "ASPA ", "IRR "} {
		if strings.HasPrefix(l, head) {
			return i
		}
	}
	return 5
}

// reasonOrder : 근거 글 목록을 중요도 순으로 (화면 짧은 표시, 원본은 그대로)
func reasonOrder(reasons []string) []string {
	out := slices.Clone(reasons)
	slices.SortStableFunc(out, func(a, b string) int { return reasonRank(a) - reasonRank(b) })
	return out
}

// signedText : 80 -> "+80", -60 -> "-60", 0 -> "0"
func signedText(n int) string {
	if n > 0 {
		return "+" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// ReasonTag : 근거 글 하나의 짧은 표시 (표에서 펼치지 않고 보임)
type ReasonTag struct {
	Label string // REG Mismatch / BGP Known / ROV Invalid Origin / ASPA Invalid / IRR Match .. (이름 = docs/score.md, 11-27 사용자)
	Class string // bad / warn / ok / "" (알림용) = 색
}

// reasonTag : 근거 글 -> 짧은 표시. 글 머리로 가름 (judge.go 의 글과 맞춤, DB 이력의 글도 같은 꼴).
// code 를 따로 두지 않는 까닭 : 건 / DB 에는 글만 있음
func reasonTag(text string) ReasonTag {
	if t := reasonTagEn(reasonText(text, "en")); t.Label != "tag_other" { // 옛 한국어 글 (DB) 도 영어로 바꾼 뒤 가름
		return t
	}
	return reasonTagKo(text) // 번역 틀에 안 맞는 옛 한국어 글 = 글머리로 (11-26 ~ 12-01 의 글)
}

// reasonTagEn : 영어 근거 글 (judge.go) -> 표시. 12-03 전 글 "RPKI .." 도 ROV 로 보임
func reasonTagEn(text string) ReasonTag {
	if strings.HasPrefix(text, "RPKI ") {
		text = "ROV " + text[len("RPKI "):]
	}
	switch {
	case strings.HasPrefix(text, watchOwnerPrefix): // 11-28 : 다른 peer 에 주인 AS 를 거친 같은 (prefix, origin) 경로 있음
		return ReasonTag{"REG Owner Path", "ok"}
	case strings.HasPrefix(text, "Watch-range "):
		return ReasonTag{"REG Mismatch", "bad"}
	case isWhiteText(text):
		return ReasonTag{"REG White", ""}
	case strings.HasPrefix(text, "ROV invalid (maxLength"):
		return ReasonTag{"ROV Invalid Length", "bad"}
	case strings.HasPrefix(text, "ROV invalid"):
		return ReasonTag{"ROV Invalid Origin", "bad"}
	case strings.HasPrefix(text, "ROV valid"):
		return ReasonTag{"ROV Valid", "ok"}
	case strings.HasPrefix(text, "ROV not-found"):
		return ReasonTag{"ROV Notfound", ""}
	case strings.HasPrefix(text, "ASPA invalid"):
		return ReasonTag{"ASPA Invalid", "bad"}
	case strings.HasPrefix(text, "ASPA valid"):
		return ReasonTag{"ASPA Valid", "ok"}
	case strings.HasPrefix(text, "ASPA unknown"):
		return ReasonTag{"ASPA Unknown", ""}
	case strings.HasPrefix(text, "IRR: "):
		switch {
		case strings.Contains(text, "has this origin"):
			return ReasonTag{"IRR Match", "ok"}
		case strings.Contains(text, "other origins only"):
			return ReasonTag{"IRR Mismatch", "warn"}
		}
		return ReasonTag{"IRR None", ""}
	case strings.HasPrefix(text, "AS Path has the covering-history origin"): // 11-27 사용자 : New Origin 인데 원래 주인 AS 를 거쳐 옴 = 하이제킹 아님
		return ReasonTag{"BGP Owner Path", "ok"}
	case strings.HasPrefix(text, "BGP history"):
		// 11-27 : 옛 글 (DB) 의 "처음 보는 prefix" / "시간만 있었음" (전 New prefix / Seen) 도 Unknown
		switch {
		case strings.Contains(text, "not a new origin"), strings.Contains(text, "new prefix"), strings.Contains(text, " only "):
			return ReasonTag{"BGP Unknown", ""}
		case strings.Contains(text, " is new"), strings.Contains(text, " is a new origin"):
			return ReasonTag{"BGP New Origin", "warn"}
		}
		return ReasonTag{"BGP Known", "ok"} // 11-27 : L / S 없앰 (옛 글도 Known)
	}
	return ReasonTag{"tag_other", ""} // 모르는 글 = "기타" (틀이 이름표를 T 로 바꿈, 다른 이름표 REG Mismatch .. 는 사전에 없어 그대로)
}

// reasonTagKo : 옛 한국어 근거 글 (DB 에 남은 것) 의 글머리 분류. 새 글은 영어 (reasonTagEn)
func reasonTagKo(text string) ReasonTag {
	if strings.HasPrefix(text, "ROV ") { // 12-03 DB 를 ROV 로 바꾼 글 (아래는 옛 RPKI 이름으로 가름)
		text = "RPKI " + text[len("ROV "):]
	}
	switch {
	case strings.HasPrefix(text, "감시 대역 주인 경유 "): // 11-28 : 다른 peer 에 주인 AS 를 거친 같은 (prefix, origin) 경로 있음
		return ReasonTag{"REG Owner Path", "ok"}
	case strings.HasPrefix(text, "감시 대역 "), strings.HasPrefix(text, "집중 감시 대역 "): // 지금 "감시 대역 오류 .." + 옛 글 (DB)
		return ReasonTag{"REG Mismatch", "bad"}
	case strings.HasPrefix(text, "White List ") || strings.HasPrefix(text, "예외 "): // 지금 "White List .." + 11-26 전 "예외 .."
		return ReasonTag{"REG White", ""}
	case strings.HasPrefix(text, "RPKI invalid (maxLength"):
		return ReasonTag{"ROV Invalid Length", "bad"}
	case strings.HasPrefix(text, "RPKI invalid"):
		return ReasonTag{"ROV Invalid Origin", "bad"}
	case strings.HasPrefix(text, "RPKI valid"):
		return ReasonTag{"ROV Valid", "ok"}
	case strings.HasPrefix(text, "RPKI not-found"):
		return ReasonTag{"ROV Notfound", ""}
	case strings.HasPrefix(text, "IRR "):
		switch {
		case strings.Contains(text, "이 origin 있음"):
			return ReasonTag{"IRR Match", "ok"}
		case strings.Contains(text, "다른 origin 만"):
			return ReasonTag{"IRR Mismatch", "warn"}
		}
		return ReasonTag{"IRR None", ""}
	case strings.HasPrefix(text, "AS Path 에 덮는 이력 origin"): // 11-27 사용자 : New Origin 인데 원래 주인 AS 를 거쳐 옴 = 하이제킹 아님
		return ReasonTag{"BGP Owner Path", "ok"}
	case strings.HasPrefix(text, "과거 BGP"):
		// 11-27 : 옛 글 (DB) 의 "처음 보는 prefix" / "시간만 있었음" (전 New prefix / Seen) 도 Unknown
		switch {
		case strings.Contains(text, "새 origin 아님"), strings.Contains(text, "처음 보는 prefix"), strings.Contains(text, "시간만 있었음"):
			return ReasonTag{"BGP Unknown", ""}
		case strings.Contains(text, "는 처음"), strings.Contains(text, "는 새 origin"):
			return ReasonTag{"BGP New Origin", "warn"}
		}
		return ReasonTag{"BGP Known", "ok"} // 11-27 : L / S 없앰 (옛 글도 Known)
	}
	return ReasonTag{"tag_other", ""} // 모르는 글 = "기타" (틀이 이름표를 T 로 바꿈, 다른 이름표 REG Mismatch .. 는 사전에 없어 그대로)
}

// endWhyName : 닫힌 까닭 (event.go EndWhy) -> 화면 글 (사전 why_<까닭>). recv:<AS> = "Origin AS1234 로 수신" (11-27 사용자, 그 경로에 의심 아닌 update 가 옴),
// owner:<AS> = "AS4766 경유 경로 수신" (11-28), 모르는 것은 그대로
func endWhyName(why, lang string) string {
	if as, ok := strings.CutPrefix(why, "recv:"); ok {
		return fmt.Sprintf(tr(lang, "why_recv"), as)
	}
	if as, ok := strings.CutPrefix(why, "owner:"); ok { // 11-28 : 다른 peer 에 주인 AS 를 거친 같은 (prefix, origin) 경로가 옴
		return fmt.Sprintf(tr(lang, "why_owner"), as)
	}
	if s, ok := dict[lang]["why_"+why]; ok {
		return s
	}
	return why
}

// webHistory : 이력 (DB) = BGP 광고가 끝난 (닫힌) 건. 한 줄 = (prefix, origin) 묶음 (webhist.go). k = real (기본, 실제 하이제킹 = incident, 기존 nms "하이제킹 이력") /
// alert (닫힌 감시 대역 경보) / white (Whitelist 이력). cat / v 로 거름 (없으면 모두).
// cat=world = 국제 (11-28 사용자) : alert = 닫힌 국제 의심 (국제 화면 아래 종료된 하이제킹 표와 같음, 발생마다 한 줄), real / white = 빈 표 (real 은 나중에 등록 기능이 생기면).
// "국내 전체" (cat 없음, 11-28 사용자 : 전 "모든 구분") 에는 국제를 넣지 않음 (국제 닫힌 건이 훨씬 많음). 옛 주소 k=world (묶음 목록) = k=alert&cat=world
func (d *daemon) webHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cat := catParam(q)
	v, k := q.Get("v"), q.Get("k")
	if v != "4" && v != "6" {
		v = ""
	}
	if k != "alert" && k != "white" && k != "world" {
		k = "real"
	}
	world := q.Get("cat") == "world" || k == "world"
	if world { // 국제 = 구분 없음
		cat = 0
	}
	catQ := strconv.Itoa(cat) // 탭 / 페이지 링크의 cat 값
	if world {
		catQ = "world"
	}
	lang := d.lang(r)
	titles := map[string]string{
		"real":  tr(lang, "h_real"),
		"alert": tr(lang, "h_alert"),
		"white": tr(lang, "h_white"), // 11-28 사용자 : 전 "예외 (White List) 처리 이력"
		"world": tr(lang, "t_ended"),
	}
	data := map[string]any{"Title": titles[k], "Cat": cat, "CatQ": catQ, "World": world, "V": v, "K": k}
	if d.dbw() == nil {
		data["Err"] = tr(lang, "no_db")
		d.render(w, r, "history", "hist", data)
		return
	}
	page, _ := strconv.Atoi(q.Get("p"))
	// pr + as = 묶음 하나의 줄 (묶음 표의 Prefix 를 누르면, 11-26 사용자 : 지금 상태 prefix 화면이 아니라 그 이력). 국제 줄의 링크는 k=world
	pr, perr := netip.ParsePrefix(q.Get("pr"))
	as, aerr := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(q.Get("as")), "AS"), 10, 32)
	if perr == nil && aerr == nil {
		dcat := 0 // 상세는 구분을 거르지 않음. 구분이 정해진 사람 (Guest / Operator) 은 허용 검사 (auth.go scopeOK) 가 본 cat 만 = 국제는 국제 줄만, 구분은 그 구분 줄만 (11-28 점검)
		if d.who(r).Scope != nil {
			if world && k == "real" {
				dcat = -1 // 국제 실제 하이제킹 = category 0 줄만 (detailWhere)
			} else if world {
				k = "world"
			} else {
				dcat = max(cat, 1) // cat 0 은 scopeOK 를 통과하지 못하지만, 통과해도 아무 줄도 안 나오게
			}
		}
		d.historyDetail(w, r, data, k, "/history?k="+k+"&cat="+catQ+"&v="+v, pr.Masked().String(), uint32(as), page, dcat)
		return
	}
	if k == "world" {
		k = "alert"
		data["K"], data["Title"] = k, titles[k]
	}
	base := "/history?k=" + k + "&cat=" + catQ + "&v=" + v
	// as 만 있으면 (pr 없이) 그 origin 의 묶음만 (11-30 : 한 AS 의 여러 건을 한 화면에서 골라 실제 하이제킹 이력으로)
	asW, asA := "", []any{}
	if aerr == nil {
		asW, asA = " AND origin = ?", []any{uint32(as)}
		base += "&as=" + strconv.FormatUint(as, 10)
		data["Filter"] = asText(uint32(as)) + " (origin)"
	}
	var t histTable
	var err error
	kind := k
	switch {
	case world && k == "alert": // 11-27 사용자 : 감시 대역 밖 닫힌 건 = 하이제킹 의심 발생 이력 (DB 에 [db] keep 동안)
		where, args := "watch = 0 AND time_end IS NOT NULL AND end_why <> 'known'"+asW, asA // known 지남 = Whitelist 이력 (11-29)
		if v != "" {
			where, args = where+" AND family = ?", append(args, v)
		}
		kind = "world"
		t, err = d.eventGroups(r.Context(), lang, kind, where, args, page, base, "")
		t.PKey = "p" // eventGroups 는 국제 화면 (아래 표 = wp) 기준
		t.histPage(page, base)
	case world && k == "white": // 11-29 사용자 : 국제 Whitelist 이력 = known 넘게 있어 알람에서 빠진 국제 건 (닫힌 이유 known)
		where, args := "watch = 0 AND time_end IS NOT NULL AND end_why = 'known'"+asW, asA
		if v != "" {
			where, args = where+" AND family = ?", append(args, v)
		}
		kind = "world"
		t, err = d.eventGroups(r.Context(), lang, kind, where, args, page, base, "")
		t.PKey = "p"
		t.histPage(page, base)
	case world: // 국제 실제 하이제킹 = 이력 화면에서 국제 의심을 골라 넣은 것 (category 0, 11-30 사용자)
		where, args := "category = 0"+asW, asA
		if v != "" {
			where, args = where+" AND family = ?", append(args, v)
		}
		t, err = d.incidentGroups(r.Context(), lang, where, args, page, base)
		t.Head = "realw"
	case k == "real":
		where, args := "category > 0"+asW, asA // 국내 전체 = 국제 (category 0) 빼고
		if cat > 0 {
			where, args = where+" AND category = ?", append(args, cat)
		}
		if v != "" {
			where, args = where+" AND family = ?", append(args, v)
		}
		t, err = d.incidentGroups(r.Context(), lang, where, args, page, base)
	default:
		where, args := "watch = 1 AND white = ? AND time_end IS NOT NULL"+asW, append([]any{k == "white"}, asA...)
		if cat > 0 {
			where, args = where+" AND watch_category = ?", append(args, cat)
		}
		if v != "" {
			where, args = where+" AND family = ?", append(args, v)
		}
		t, err = d.eventGroups(r.Context(), lang, k, where, args, page, base, "")
	}
	if err != nil {
		data["Err"] = "DB : " + err.Error()
	}
	t.Title, t.Icon, t.Kind = titles[k], "clock", kind
	if world {
		t.Title = fmt.Sprintf(tr(lang, "t_world_pre"), t.Title)
	}
	if d.canWrite(r) {
		histPick(&t, catQ)
	}
	if m := q.Get("msg"); m != "" {
		data["Msg"], data["MsgKind"] = m, "info"
		if isFail(lang, m) {
			data["MsgKind"] = "bad"
		}
	}
	data["Table"] = t
	d.render(w, r, "history", "hist", data)
}

// histPick : 이력 묶음 표에 고르기 칸 (11-30 사용자 : 화면에서 골라 실제 하이제킹 이력으로). 의심 / Whitelist / 국제 = 넣기,
// 실제 하이제킹 = 빼기 (이 화면이 넣은 묶음만 고를 수 있음, nms 에서 옮긴 것은 칸만 비움). 닫히지 않은 묶음은 고르지 않음
func histPick(t *histTable, catQ string) {
	t.Pick, t.PickCat = "add", catQ
	if t.Kind == "real" {
		t.Pick = "del"
	}
	for i := range t.Rows {
		r := &t.Rows[i]
		r.PickCol = true
		src, _, _ := strings.Cut(r.Why, " · ")
		switch {
		case t.Kind == "real" && strings.Contains(src, "hijackwatch"):
			r.Pick = r.Prefix + " " + strconv.FormatUint(uint64(r.OriginNum), 10)
		case t.Kind != "real" && r.End != "":
			r.Pick = r.Kind + " " + r.Prefix + " " + strconv.FormatUint(uint64(r.OriginNum), 10) + " " + strconv.FormatUint(r.Ep, 10)
		}
	}
}

// webHistoryPost : POST /history = 고른 묶음을 실제 하이제킹 이력에 넣기 (action real_add) / 빼기 (real_del).
// 끝나면 실제 하이제킹 이력 탭 (같은 구분 / 국제) 으로 (PRG)
func (d *daemon) webHistoryPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
		return
	}
	lang := d.lang(r)
	switch {
	case !d.canWrite(r):
		http.Error(w, tr(lang, "no_write_e"), http.StatusForbidden)
		return
	case !d.sameOrigin(r):
		http.Error(w, tr(lang, "cross_site"), http.StatusForbidden)
		return
	}
	catQ := r.Form.Get("cat")
	if _, err := strconv.Atoi(catQ); err != nil && catQ != "world" {
		catQ = ""
	}
	m := d.doIncident(r, lang)
	// 새로 고침해도 다시 보내지 않게 (PRG). 상대 주소 (앞단 /hijack/ 아래에서도 맞게)
	w.Header().Set("Location", "history?k=real&cat="+catQ+"&msg="+url.QueryEscape(m))
	w.WriteHeader(http.StatusSeeOther)
}

// doIncident : 넣기 / 빼기 -> 결과 글 (그 언어로, 실패면 tr(lang, "fail") 로 시작 = isFail)
func (d *daemon) doIncident(r *http.Request, lang string) string {
	if d.dbw() == nil {
		return tr(lang, "inc_nodb")
	}
	items := r.Form["it"]
	if len(items) == 0 {
		return tr(lang, "hg_none_q")
	}
	if len(items) > 500 {
		return tr(lang, "inc_max")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	who, scope := d.actor(r), d.who(r).Scope
	db := d.dbw().db
	if r.Form.Get("action") == "real_del" {
		n, err := incidentUnmark(ctx, db, items, scope)
		if err != nil {
			return tr(lang, "fail") + err.Error()
		}
		logf("real hijack history removed : groups %d, rows %d (%s)", len(items), n, who)
		return fmt.Sprintf(tr(lang, "inc_del"), len(items), n)
	}
	d.mu.Lock()
	names := d.asn
	d.mu.Unlock()
	g, added, dup, err := incidentMark(ctx, db, items, strings.TrimSpace(r.Form.Get("note")), names, scope)
	if err != nil {
		return tr(lang, "fail") + err.Error()
	}
	logf("real hijack history added : groups %d, new rows %d, already present %d (%s)", g, added, dup, who)
	return fmt.Sprintf(tr(lang, "inc_add"), g, added, dup)
}

// detailWhere : 이력 상세 (묶음 하나) 의 표와 조건. k = real (incident) / alert / white / world (감시 대역 밖), ep = 발생 번호 (world 만, 숫자일 때),
// cat > 0 = 그 구분 줄만 (손님, world 는 구분 없음)
func detailWhere(k string, cat int, pr string, as uint32, ep string) (string, string, []any) {
	table, where, args := "incident", "prefix = ? AND origin = ?", []any{pr, as}
	if k != "real" {
		table, where, args = "event", "watch = 1 AND white = ? AND time_end IS NOT NULL AND prefix = ? AND origin = ?", []any{k == "white", pr, as}
	}
	if k == "world" {
		where, args = "watch = 0 AND time_end IS NOT NULL AND prefix = ? AND origin = ?", []any{pr, as}
		if n, err := strconv.ParseUint(ep, 10, 64); err == nil { // 발생 하나 (종료된 하이제킹 표의 한 줄, 11-27)
			where, args = where+" AND episode = ?", append(args, n)
		}
	}
	if cat < 0 && k == "real" { // 국제 (category 0) 줄만
		where += " AND category = 0"
	}
	if cat > 0 && k != "world" {
		col := "watch_category"
		if k == "real" {
			col = "category"
		}
		where, args = where+" AND "+col+" = ?", append(args, cat)
	}
	return table, where, args
}

// historyDetail : 이력 화면의 (prefix, origin) 묶음 하나 = 묶지 않은 줄 (라우터 / peer 마다). 구분 / 주소 거르기는 쓰지 않음
// cat > 0 = 그 구분 줄만 (손님)
func (d *daemon) historyDetail(w http.ResponseWriter, r *http.Request, data map[string]any, k, base, pr string, as uint32, page, cat int) {
	self := base + "&pr=" + pr + "&as=" + strconv.FormatUint(uint64(as), 10)
	var t webTable
	var err error
	ep := r.URL.Query().Get("ep")
	table, where, args := detailWhere(k, cat, pr, as, ep)
	if _, err := strconv.ParseUint(ep, 10, 64); err == nil && k == "world" {
		self += "&ep=" + ep
	}
	if k == "real" {
		t, err = d.incidentPage(r.Context(), where, args, max(page, 0), self)
	} else {
		t, err = d.historyPage(r.Context(), d.lang(r), where, args, max(page, 0), self)
	}
	for i := range t.Rows {
		t.Rows[i].NoW = k == "world"
	}
	if err == nil {
		data["Graph"], data["GraphN"], err = d.histGraph(r.Context(), d.lang(r), table, where, args) // 11-26 사용자 : 이력 줄의 AS Path 그래프
	}
	if err != nil {
		data["Err"] = "DB : " + err.Error()
	}
	t.Title, t.Icon, t.Kind = fmt.Sprintf(tr(d.lang(r), "h_detail_title"), pr, asText(as), data["Title"].(string)), "clock", k
	data["RealW"] = k == "real" && len(t.Rows) > 0 && t.Rows[0].Cat == 0 // 국제 실제 하이제킹 = 등록 AS 자리에 피해 AS
	if k == "world" {                                                    // 11-27 : 닫힌 국제 의심 목록은 국제 화면 아래 표
		base = "/suspects?v=4"
		if strings.Contains(pr, ":") {
			base = "/suspects?v=6"
		}
	}
	data["Detail"], data["Back"], data["Pr"], data["AS"] = t, base, pr, as
	d.render(w, r, "history", "hist", data)
}

// historyPage : DB 에서 한 페이지 (webPage 줄) + 전체 수
func (d *daemon) historyPage(ctx context.Context, lang, where string, args []any, page int, base string) (webTable, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	db := d.dbw().db
	d.mu.Lock()
	names := d.asn
	d.mu.Unlock()
	var t webTable
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM event WHERE "+where, args...).Scan(&t.Total); err != nil {
		return t, err
	}
	t.Pages = max(1, (t.Total+webPage-1)/webPage)
	page = min(page, t.Pages-1)
	t.Page = page + 1
	rs, err := db.QueryContext(ctx, "SELECT prefix, origin, router_name, peer, peer_as, path, watch_prefix, watch_as, watch_descr, watch_category, score, level, reasons,"+
		" time_first, time_last, time_end, end_why FROM event WHERE "+where+" ORDER BY time_end DESC, id DESC LIMIT ? OFFSET ?",
		append(args, webPage, page*webPage)...)
	if err != nil {
		return t, err
	}
	defer rs.Close()
	for rs.Next() {
		var row webRow
		var origin, peerAS, wAS uint32
		var reasons, why string
		var first, last, end time.Time
		if err := rs.Scan(&row.Prefix, &origin, &row.Router, &row.Peer, &peerAS, &row.Path, &row.WPrefix, &wAS, &row.WDescr, &row.Cat,
			&row.Score, &row.Level, &reasons, &first, &last, &end, &why); err != nil {
			return t, err
		}
		row.Origin, row.PeerAS, row.WAS, row.OriginNum = asText(origin), asText(peerAS), asText(wAS), origin
		row.OriginName, row.PeerName = names.Short(origin), names.Short(peerAS)
		row.Reasons = strings.Split(reasons, "\n")
		const f = "2006-01-02 15:04:05"
		row.First, row.Last, row.End = first.Local().Format(f), last.Local().Format(f), end.Local().Format(f)
		row.Why = endWhyName(why, lang)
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

// alarmSrc : 화면의 경보 소리 주소. 파일 시각을 붙여 파일을 바꾸면 주소도 바뀜 = 브라우저가 하루 캐시 (max-age) 의 옛 소리를 쓰지 않음 (11-26).
// alarm_sound 가 없으면 "" (소리 파일 없음)
func (d *daemon) alarmSrc() string {
	if d.cfg.AlarmSound == "" {
		return ""
	}
	src := "alarm.mp3"
	if fi, err := os.Stat(d.cfg.AlarmSound); err == nil {
		src += "?v=" + strconv.FormatInt(fi.ModTime().Unix(), 10)
	}
	return src
}

// webAlarm : 경보 소리 파일 ([http] alarm_sound)
func (d *daemon) webAlarm(w http.ResponseWriter, r *http.Request) {
	if d.cfg.AlarmSound == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "audio/mpeg")
	w.Header().Set("Cache-Control", "max-age=86400")
	http.ServeFile(w, r, d.cfg.AlarmSound)
}

// render : 틀 이름으로 쓰기 (active = 왼쪽 메뉴에서 밝힐 항목) + 왼쪽 메뉴 (화면 = view.go : 구분 순서, 국제 줄). 틀 오류는 프로그램 오류 = 500
func (d *daemon) render(w http.ResponseWriter, r *http.Request, name, active string, data map[string]any) {
	v := d.viewOf(r)
	data["Nav"], data["Active"], data["Now"] = d.navOf(v, d.lang(r)), active, time.Now().Format("2006-01-02 15:04:05")
	data["NavWorld"] = v == nil || v.World
	me := d.who(r)
	data["Me"], data["AuthOn"], data["Guest"], data["Admin"] = me, d.cfg.AuthOn, me.Role == roleGuest, me.Role == roleAdmin
	data["Viewer"] = me.Role == roleViewer                 // Viewer 는 이력 메뉴 없음 (12-03 사용자)
	data["ScopeWorld"] = me.Scope == nil || me.Scope.World // 분석 메뉴의 RPKI Invalid / 경로 조회 (국제 화면에서 가는 것)
	// 구분이 정해진 사람 (Guest / Operator) = 이력 메뉴는 첫 구분으로
	if me.Scope != nil {
		if len(me.Scope.Cats) > 0 {
			data["HistCat"] = strconv.Itoa(me.Scope.Cats[0])
		} else {
			data["HistCat"] = "world"
		}
	}
	// 언어 (i18n.go) : ?lang 으로 고른 것은 쿠키에 남김 (장승과 같음). LangHref = 화면 위 한국어 / English 단추 (지금 주소 + lang)
	lang := d.lang(r)
	if q := r.URL.Query().Get("lang"); q == lang {
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: lang, Path: "/", MaxAge: 365 * 86400, SameSite: http.SameSiteLaxMode, HttpOnly: true, Secure: d.cfg.CookieSecure})
	}
	data["Lang"] = lang
	href := map[string]string{}
	for _, l := range []string{"ko", "en"} {
		q := r.URL.Query()
		q.Set("lang", l)
		href[l] = "?" + q.Encode()
	}
	data["LangHref"] = href
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Accept-Language, Cookie")
	if err := tmplFor(lang).ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// agoText : "3 분 전" 꼴
func agoText(t time.Time, lang string) string {
	if t.IsZero() {
		return "-"
	}
	s := time.Since(t)
	switch {
	case s < time.Minute:
		return fmt.Sprintf(tr(lang, "ago_s"), int(s.Seconds()))
	case s < time.Hour:
		return fmt.Sprintf(tr(lang, "ago_m"), int(s.Minutes()))
	case s < 48*time.Hour:
		return fmt.Sprintf(tr(lang, "ago_h"), int(s.Hours()))
	}
	return fmt.Sprintf(tr(lang, "ago_d"), int(s.Hours()/24))
}

// commaInt : 1234567 -> 1,234,567
func commaInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// webIcons : 작은 SVG 아이콘 (바깥 글꼴 없이). currentColor 로 글자색을 따름
var webIcons = map[string]string{
	"shield": `<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z"/>`,
	"check":  `<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>`,
	"alert":  `<path d="M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>`,
	"grid":   `<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>`,
	"search": `<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>`,
	"copy":   `<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>`,
	"clock":  `<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>`,
	"graph":  `<circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.5 12h3l6-6M10.5 12l6 6"/>`,
	"tool":   `<path d="M14.7 6.3a4 4 0 0 0 5 5L22 14l-8 8-2.3-2.3a4 4 0 0 0-5-5L4 12l2.3-2.3a4 4 0 0 0 5-5L14 2Z"/>`,
	"mail":   `<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>`,
	"pulse":  `<path d="M3 12h4l3-8 4 16 3-8h4"/>`,
	"spk":    `<path d="M11 5 6 9H2v6h4l5 4V5Z"/><path d="M15.5 8.5a5 5 0 0 1 0 7M19 5a10 10 0 0 1 0 14"/>`,
	"spkoff": `<path d="M11 5 6 9H2v6h4l5 4V5Z"/><path d="m22 9-6 6M16 9l6 6"/>`,
	"user":   `<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/>`,
	"lock":   `<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>`,
	"gear":   `<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9 7 7M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1 7 17M17 7l2.1-2.1"/>`,
	"chart":  `<path d="M3 3v18h18"/><path d="m7 15 4-5 3 3 5-6"/>`,
	"fold":   `<path d="m11 17-5-5 5-5M18 17l-5-5 5-5"/>`,
	"unfold": `<path d="m13 17 5-5-5-5M6 17l5-5-5-5"/>`,
	"pin":    `<path d="M9 4h6l-1 6 3 3H7l3-3-1-6ZM12 16v5"/>`,
	"menu":   `<path d="M4 6h16M4 12h16M4 18h16"/>`,
	"x":      `<path d="M6 6l12 12M18 6 6 18"/>`,
}

var webTmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": func(t time.Time) string { return agoText(t, "ko") }, // 언어마다 (English 묶음은 init 에서 바꿈)
	"at": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Local().Format("2006-01-02 15:04:05")
	},
	"num":      func(n int64) string { return commaInt(n) },
	"inum":     func(n int) string { return commaInt(int64(n)) },
	"lt":       localTime, // BMP 시각 (UTC 글) -> 이 서버 시각
	"contains": strings.Contains,
	"join":     strings.Join,
	"tag":      reasonTag,
	"order":    reasonOrder,
	"rl":       reasonLines,                                            // 펼친 근거 (점수 + 합계)
	"victim":   func(rs []string) string { return victimAS(rs, "ko") }, // 피해 AS (New Origin 근거의 덮는 이력 다른 origin)
	"rtext":    func(s string) string { return s },                     // 근거 글 (English = reasonen.go)
	"args":     func(a ...string) []string { return a },                // 작은 틀에 값 여럿 (계정 화면 단추)
	"icon": func(name string) template.HTML {
		return template.HTML(`<svg class="ic i-` + name + `" viewBox="0 0 24 24" aria-hidden="true">` + webIcons[name] + `</svg>`)
	},
	"T": func(k string) string { return tr("ko", k) }, // 화면 글 (i18n.go). English 묶음은 아래 init 에서 바꿈
}).Parse(webCSS + webHTML))

// tmplEn : 같은 틀의 English 묶음 (T = 영어 사전). 모든 Parse 가 끝난 뒤 init 에서 복제 (장승과 같음).
// 틀에서 {{T "키"}} (장승은 {{call .T "키"}}) : 줄 / 칸 작은 틀 (grow, hrow ..) 이 화면 값 (.) 을 받지 않아 함수로 둠
var tmplEn *template.Template

func init() {
	tmplEn = template.Must(webTmpl.Clone()).Funcs(template.FuncMap{
		"T":      func(k string) string { return tr("en", k) },
		"ago":    func(t time.Time) string { return agoText(t, "en") },
		"victim": func(rs []string) string { return victimAS(rs, "en") },
		"rtext":  func(s string) string { return reasonText(s, "en") },
	})
}

// tr : 그 언어의 글 (i18n.go dict, 없으면 키 이름 그대로 = 장승 T 와 같음)
func tr(lang, k string) string {
	if v, ok := dict[lang][k]; ok {
		return v
	}
	return k
}

// isFail : 결과 글이 실패인지 (그 언어의 "실패 : " / "잘못된 " 으로 시작) = 알림 띠 색
func isFail(lang, m string) bool {
	return strings.HasPrefix(m, tr(lang, "fail")) || strings.HasPrefix(m, tr(lang, "wrong"))
}

// lang : 이 요청의 화면 언어 (i18n.go pickLang)
func (d *daemon) lang(r *http.Request) string { return pickLang(r, d.cfg.Lang) }

// tmplFor : 언어에 맞는 틀 묶음 (ko = webTmpl, 나머지 = tmplEn)
func tmplFor(lang string) *template.Template {
	if lang == "ko" {
		return webTmpl
	}
	return tmplEn
}
