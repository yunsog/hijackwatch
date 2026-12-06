// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 웹 화면 : 감시 대역 경보 / 예외 / 감시 밖 / 조회가 틀대로 나오는지
func TestWebPages(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망"}
	mdir := t.TempDir()
	ex, _ := os.ReadFile("deploy/mitigation.example.tmpl")
	os.WriteFile(filepath.Join(mdir, "category1.tmpl"), ex, 0o644)
	j.cfg.MitigDir = mdir
	j.cfg.Embeds = []EmbedDef{{Key: "bgp", Title: "BGP 업데이트", URL: "https://k/app#/view/x?embed=true", Link: "https://k/app#/view/x", Height: 180, Cut: 56, Role: roleViewer}} // 위 56px 잘라 숨김
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), routerNames: map[netip.Addr]string{mustAddr("192.0.2.1"): "R1"}}
	buf := make([]string, 0, maxFields)
	feed := func(set map[int]string) {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	feed(map[int]string{16: "64509", 14: " 64502 64509"})                                // 감시 대역 (level 1) 탈취
	feed(map[int]string{10: "203.0.113.128", 11: "25", 16: "64509", 14: " 64502 64509"}) // 예외 (white)
	feed(map[int]string{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"})        // 감시 밖 RPKI invalid
	h := d.apiHandler()
	get := func(url string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s : %d", url, w.Code)
		}
		b, _ := io.ReadAll(w.Body)
		return string(b)
	}
	cases := []struct {
		url  string
		want []string
	}{
		{"/logo.svg", []string{"<svg", "#D9A21B"}},
		{"/favicon.svg", []string{"<svg"}},
		{"/", []string{`id="seg-sound"`, `onclick="hwTheme('dark')"`, `<a class="sw on" href="?lang=ko" lang="ko">한국어</a>`, `<html lang="ko">`, `id="lv-top" data-live`, `id="lv-main" data-live`, `<noscript><meta http-equiv="refresh" content="60"></noscript>`, `href="favicon.svg"`, `src="logo.svg"`, `id="hw-alarm"`, `data-key="1" data-count="1"`, `data-key="world" data-count="1"`, `class="spk" role="button"`, "우리망", "하이제킹 2 건 감지", "우리망 1, 국제 1", `href="/suspects?v=4"`, `<section class="card embed-c" data-k="bgp">`, `<span>BGP 업데이트</span><span class="embed-b"><a class="btn" href="https://k/app#/view/x" target="_blank" rel="noopener">새 창 ↗</a><button type="button" class="btn" onclick="hwEmbed(this.closest('.embed-c'))">`, `<div class="embed-w" style="--h:180px;--cut:56px"><iframe class="embed" src="https://k/app#/view/x?embed=true" title="BGP 업데이트">`, `class="hj-title" href="/suspects?v=all"`, `class="hj-title" href="/watch?cat=1&amp;v=all"`, `href="/check?prefix=198.51.100.0/23&amp;origin=AS64503"`, `>1 건</span>`, `>경로 1</span>`, "Whitelist: 1", "203.0.113.0<small>/24</small>", "1 라우터 · 1 peer",
			`href="/prefix?cat=1&amp;pr=203.0.113.0/24&amp;as=64509"`}},
		{"/watch?cat=1&v=4", []string{"Hijacking: 우리망 IPv4", `<a class="on" href="/watch?cat=1`,
			`<td class="mono">203.0.113.0/24</td><td class="mono">AS64501</td>`, `<td class="n">1</td><td class="n">1</td><td class="mono path" title="64502 64509">`, `<span class="tag bad">REG Mismatch</span>`, `<tr class="rx" hidden><td colspan="12">`,
			"<th>라우터 수</th>", `AS Path (예)</th><th><a href="/watch?cat=1&amp;v=4&amp;s=wprefix`}},
		{"/watch?cat=1&v=4&pr=203.0.113.128/25", []string{"203.0.113.128/25</b> 만 보는 중", "감지된 하이제킹이 없습니다."}},
		{"/watch?cat=1&v=6", []string{"우리망 IPv6", "감지된 하이제킹이 없습니다.", `id="seg-auto"`, `data-sec="60"`}},
		{"/suspects", []string{"198.51.100.0/23", `href="/suspects?v=4&as=64503" title="이 AS 의 의심 건만">AS64503</a>`, `href="/suspects?v=4&amp;s=dur&amp;d=1">기간</a>`, `AS Path (예)</th><th class="sorted"><a href="/suspects?v=4&amp;s=first`, "Hijacking: 국제 IPv4", "하이제킹", `<a class="on" href="/suspects?v=4">IPv4</a>`, `title="IPv4 + IPv6">국제</a><a class="on" href="/suspects?v=4">IPv4</a>`, `발생 ▼`, "<th>Org Name</th>", `<tr class="rx" hidden><td colspan="10">`}},
		{"/suspects?v=4&as=64503", []string{"AS64503 의 하이제킹", "AS64503 (origin)</b> 만 보는 중", `href="/suspects?v=4&amp;as=64503&amp;s=dur&amp;d=1">기간</a>`, "198.51.100.0/23"}},
		{"/invalid?v=4&as=64503", []string{"AS64503 의 ROV Invalid", "AS64503 (origin)</b> 만 보는 중", `title="IPv4 + IPv6">ROV Invalid</a><a class="on" href="/invalid?v=4">IPv4</a>`}},
		{"/invalid?v=all", []string{"ROV Invalid IPv4 &#43; IPv6", `<a class="nm on" href="/invalid?v=all" title="IPv4 + IPv6">ROV Invalid</a>`, `<a class="on" href="/invalid?v=all">IPv4 + IPv6</a><a href="/invalid?v=4">IPv4</a>`}},
		{"/suspects?v=4&as=64999", []string{"AS64999 (origin)</b> 만 보는 중", "감지된 하이제킹이 없습니다."}},
		{"/suspects?v=all", []string{"Hijacking: 국제 IPv4 &#43; IPv6", "198.51.100.0/23", `<a class="on" href="/suspects?v=all">IPv4 + IPv6</a>`, `<a class="nm on" href="/suspects?v=all" title="IPv4 + IPv6">국제</a>`, `<a class="on" href="/suspects?v=all">IPv4 + IPv6</a><a href="/suspects?v=4">IPv4</a>`, `href="/suspects?v=all&amp;s=dur&amp;d=1">기간</a>`}},
		{"/watch?cat=1&v=all", []string{"Hijacking: 우리망 IPv4 &#43; IPv6", "203.0.113.0/24", `<a class="on" href="/watch?cat=1&v=all">IPv4 + IPv6</a>`, `<a class="nm on" href="/watch?cat=1&v=all" title="IPv4 + IPv6">우리망</a>`}},
		{"/suspects?v=6", []string{`id="seg-auto"`, "Hijacking: 국제 IPv6", "감지된 하이제킹이 없습니다.", `<a class="on" href="/suspects?v=6">IPv6</a>`}},
		{"/check?prefix=203.0.113.0/24&origin=AS64509", []string{"203.0.113.0/24 AS64509", "(watch)", "203.0.113.0/24 의 Hijack 목록", "AS Path 그래프", `title="64502 64509">64502 64509</td>`}},
		{"/check?prefix=198.51.100.0/23&origin=AS64503", []string{"198.51.100.0/23 의 Hijack 목록", `href="/check?prefix=198.51.100.0%2f23&origin=AS64503">AS64503</a>`, "<td class=\"mono\"></td><td class=\"mono\"></td>"}},
		{"/check?prefix=x&origin=y", []string{"형식 : prefix"}},
		{"/history", []string{"실제 하이제킹 이력", "하이제킹 의심 이력", "Whitelist 이력", `href="/history?k=real&cat=world&v=" title="감시 대역 밖 (국내 전체`, "DB 를 쓰지 않음"}},
		{"/history?k=alert&cat=world", []string{"하이제킹 의심 이력", `<a class="on" href="/history?k=alert&cat=world&v=" title="감시 대역 밖 (국내 전체`, "DB 를 쓰지 않음"}},
		{"/watch?cat=1&v=4&as=64509", []string{"AS64509 의 Hijack 목록", "Whitelist : 현재 광고중 (AS64509)", "AS64509 (origin)</b> 만 보는 중"}},
		{"/watch?cat=1&v=4&s=peers&d=0", []string{`class="sorted"`, "Peer 수 ▲"}},
		{"/prefix?cat=1&pr=203.0.113.0/24&as=64509", []string{`<a class="on" href="/watch?cat=1&v=4">IPv4</a>`, "203.0.113.0/24 의 Hijack 목록", "진행 중", `<svg class="graph"`, "AS64509", "수신 1건",
			"White List에 등록하세요", "응급 조치 스크립트", "203.0.113.0/25, 203.0.113.128/25", "Null0 tag 65000"}},
		{"/prefix?cat=1&pr=203.0.113.128/25&as=64509", []string{"White List에 등록되어 있습니다", "White List 삭제",
			"응급 조치 스크립트", `onclick="hwCopy(this)"`, "203.0.113.128/26"}}, // 예외여도 응급 조치 + 복사 버튼
		{"/prefix?cat=1&pr=x", []string{"잘못된 prefix 입니다."}},
		{"/watch?lv=1&v=4", []string{"Hijacking: 우리망 IPv4"}}, // 예전 주소 (lv)
		{"/prefix?lv=1&pr=203.0.113.0/24&as=64509", []string{"203.0.113.0/24 의 Hijack 목록"}},
		{"/history?cat=1", []string{"국내 전체", `<span class="tab-gap"`}},
	}
	for _, c := range cases {
		body := get(c.url)
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s : %q 없음", c.url, w)
			}
		}
		if strings.Contains(body, "<th>점수</th>") || strings.Contains(body, `class="rsc"`) || strings.Contains(body, `class="score"`) { // 11-27 사용자 : 모든 화면 점수 없음
			t.Errorf("%s : 점수가 남음", c.url)
		}
	}
	// 바꾸기 (12-01 로그인) : Viewer = 403, Operator (그 구분) = DB 가 없으면 실패 글로 돌려보냄 (PRG), 다른 구분 = 403
	j.cfg.Groups = []ViewDef{{Key: "a", Name: "A", Cats: []int{1}}, {Key: "b", Name: "B", Cats: []int{2}}}
	view := &account{ID: "v1", Kind: kindPerson, Role: roleViewer, Gen: 1}
	opA := &account{ID: "op1", Kind: kindPerson, Role: roleOperator, Group: "a", Gen: 1}
	opB := &account{ID: "op2", Kind: kindPerson, Role: roleOperator, Group: "b", Gen: 1}
	authOn(d, view, opA, opB)
	post := func(a *account, origin string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/prefix", strings.NewReader(url.Values{"action": {"white_register"}, "cat": {"1"}, "pr": {"203.0.113.0/24"},
			"as": {"64509"}, "ip": {"203.0.113.0/24"}, "wa": {"64509"}, "name": {"x"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.RemoteAddr = "127.0.0.1:1"
		r.AddCookie(sessCookie(d, a))
		h.ServeHTTP(w, r)
		return w
	}
	if w := post(view, ""); w.Code != 403 {
		t.Errorf("Viewer POST : %d", w.Code)
	}
	if w := post(opB, ""); w.Code != 403 {
		t.Errorf("다른 구분 Operator POST : %d", w.Code)
	}
	if w := post(opA, ""); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "prefix?cat=1&") ||
		!strings.Contains(w.Header().Get("Location"), url.QueryEscape("실패 : DB")) {
		t.Errorf("Operator POST (상대 주소로 돌려보냄) : %d %s", w.Code, w.Header().Get("Location"))
	}
	// 앞단에서 보낸 POST = origins 에 있으면 받음, 다른 사이트는 403
	j.cfg.Origins = []string{"front.example"}
	if c := post(opA, "https://front.example").Code; c != 303 {
		t.Errorf("앞단에서 보낸 POST : %d", c)
	}
	if c := post(opA, "https://evil.example").Code; c != 403 {
		t.Errorf("다른 사이트 POST : %d", c)
	}
	// Viewer 의 prefix 화면 = 양식은 닫히고 안내
	wv := httptest.NewRecorder()
	rv := httptest.NewRequest("GET", "/prefix?cat=1&pr=203.0.113.0/24&as=64509", nil)
	rv.RemoteAddr = "127.0.0.1:1"
	rv.AddCookie(sessCookie(d, view))
	h.ServeHTTP(wv, rv)
	if !strings.Contains(wv.Body.String(), "바꿀 권한이 없습니다 (Operator / Admin 만).") || !strings.Contains(wv.Body.String(), `disabled class="ro"`) {
		t.Error("Viewer prefix 화면 : 안내 / 닫힌 양식 없음")
	}
	d.cfg.AuthOn = false // 로그인을 쓰지 않음 = 누구나 Admin (전과 같음)
	if !strings.Contains(get("/prefix?cat=1&pr=203.0.113.0/24&as=64509"), "White List 등록</button>") || strings.Contains(get("/prefix?cat=1&pr=203.0.113.0/24&as=64509"), "바꿀 권한이 없습니다") {
		t.Error("로그인 없음 (Admin) = 양식이 열려야 함")
	}
	// 근거 칸을 접는 규칙 (max-width 520px) 이 메일 양식 (<details>) 의 표 / 글 상자를 줄이지 않게 (11-25 화면 왼쪽 반에만 보였음)
	if b := get("/"); strings.Contains(b, "\ndetails div{") || !strings.Contains(b, ".why details div{") {
		t.Error("details div 규칙이 근거 칸 밖에도 걸림")
	}
	// 수신인 표 : 넓이 규칙 (min-width 260px) 은 메일 주소 칸에만 (체크박스에 걸려 선택 칸이 넓었음)
	if b := get("/"); strings.Contains(b, ".mailt input{") || !strings.Contains(b, ".mailt input.mto{") {
		t.Error("메일 주소 칸 넓이 규칙이 체크박스에도 걸림")
	}
	// 메일 양식 버튼 = 열림 / 닫힘 글 둘 (CSS 로 하나만 보임), 경보 소리는 상대 주소
	if b := get("/prefix?cat=1&pr=203.0.113.0/24&as=64509"); !strings.Contains(b, "메일 발송 양식 닫기") && strings.Contains(b, "메일 발송 양식") {
		t.Error("메일 양식 닫기 글")
	}
	r0 := httptest.NewRequest("GET", "/", nil)
	r0.RemoteAddr, r0.Header = "192.0.2.1:5", map[string][]string{"X-Forwarded-For": {"198.51.100.7, 192.0.2.1"}}
	if a := d.clientAddr(r0); a != "192.0.2.1" { // 믿는 앞단이 아니면 헤더를 무시
		t.Errorf("clientAddr (믿는 앞단 없음) %s", a)
	}
	d.cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	if a := d.clientAddr(r0); a != "198.51.100.7" {
		t.Errorf("clientAddr (믿는 앞단) %s", a)
	}
	d.cfg.TrustedProxies = nil
	// 모든 바꾸기 요청은 다른 사이트에서 오면 403, 화면에는 iframe 막는 헤더
	rp := httptest.NewRequest("POST", "/prefix", nil)
	rp.RemoteAddr, rp.Host = "127.0.0.1:1", "hw.example"
	rp.Header.Set("Origin", "https://evil.example")
	wp := httptest.NewRecorder()
	h.ServeHTTP(wp, rp)
	if wp.Code != 403 || wp.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("다른 사이트 POST : %d, XFO %q", wp.Code, wp.Header().Get("X-Frame-Options"))
	}
	// 허용 밖
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.99:1234"
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("허용 밖 : %d", w.Code)
	}
}

func TestCommaInt(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 71606135: "71,606,135", -1234: "-1,234"} {
		if got := commaInt(n); got != want {
			t.Errorf("%d : %s", n, got)
		}
	}
}

// 근거 글 -> 짧은 표시 (judge.go 글 꼴이 바뀌면 여기서 걸림)
func TestReasonTag(t *testing.T) {
	j := testJudge(t)
	j.cfg.HistDays, j.cfg.KnownHours = 30, 6
	now := hourOf(time.Now())
	j.hist = NewHistory(now - 40*24)
	p := mustPrefix("100.64.1.0/24")
	labels := func(origin uint32) string {
		v := j.check(&Route{Add: true, Prefix: p, Origin: origin, OriginOK: true}, true)
		var s []string
		for _, x := range v.Reasons {
			s = append(s, reasonTag(x.Text).Label)
		}
		return strings.Join(s, ",")
	}
	if got := labels(64509); got != "BGP Unknown,ROV Notfound" {
		t.Errorf("처음 보는 prefix : %s", got)
	}
	j.hist.See(p, 64520, now-1)
	if got := labels(64509); got != "BGP New Origin,ROV Notfound" {
		t.Errorf("새 origin : %s", got)
	}
	if got := labels(64520); got != "BGP Unknown,ROV Notfound" {
		t.Errorf("짧게 본 origin : %s", got)
	}
	for text, want := range map[string]string{
		"RPKI invalid (origin 다름) : VRP 198.18.0.0/15-15 AS64501":    "ROV Invalid Origin",
		"RPKI invalid (maxLength 초과) : VRP 198.18.0.0/16-24 AS64502": "ROV Invalid Length",
		"RPKI valid": "ROV Valid",
		"IRR 같은 prefix 에는 다른 origin 만 : AS64501 (APNIC)":                                            "IRR Mismatch",
		"IRR 덮는 198.18.114.0/24 에 이 origin 있음 : AS64502 (NTTCOM)":                                   "IRR Match",
		"IRR 덮는 route 객체 없음":                                                                        "IRR None",
		"과거 BGP : AS1 경로가 2026-11-25 09시 부터 6 시간 BGP 테이블에 있었음 (마지막 x)":                              "BGP Known", // 11-27 전 글 (DB)
		"과거 BGP : AS1 경로가 2026-11-25 09시 부터 6 시간 BGP 테이블에 있었음 (known 6 시간 이상, 마지막 x)":               "BGP Known",
		"과거 BGP : AS1 경로가 2026-11-25 09시 부터 50 시간 BGP 테이블에 있었음 (known_long 48 시간 이상, 마지막 x)":        "BGP Known", // 11-27 L / S 있던 때 글
		"과거 BGP : 지난 30 일 이 prefix 의 origin 은 AS1 등 1 개, AS2 는 known 미만 (RPKI valid 라 새 origin 아님)": "BGP Unknown",
		"과거 BGP : 지난 30 일 이 prefix 가 BGP 테이블에 없었음 (처음 보는 prefix)":                                   "BGP Unknown",
		"감시 대역 오류 1.0.0.0/8 (AS1, x) 인데 origin AS2":                                                 "REG Mismatch",
		"감시 대역 1.0.0.0/8 (AS1, x) 인데 origin AS2":                                                    "REG Mismatch", // 11-25 전 글 (DB)
		"집중 감시 대역 1.0.0.0/8 (AS1, x) 인데 origin AS2":                                                 "REG Mismatch", // 11-26 전 글
		"White List 1.0.0.0/8 AS2 (x) : 메일 안 함":                                                     "REG White",
		"예외 1.0.0.0/8 AS2 (x) : 메일 안 함":                                                             "REG White", // 11-26 전 글
	} {
		if got := reasonTag(text).Label; got != want {
			t.Errorf("%s : %s (기대 %s)", text, got, want)
		}
	}
}

func TestDurText(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	for first, want := range map[string]string{
		"2026-11-25 11:53:00.000000": "00:07:00",
		"2026-11-25 06:47:55.000000": "05:12:05",
		"2026-11-22 07:59:30.000000": "3 일 04:00:30",
		"2026-11-25 12:30:00.000000": "00:00:00", // 시계 차이
		"x":                          "",
	} {
		if got := durText(first, now, "ko"); got != want {
			t.Errorf("%s : %q (기대 %q)", first, got, want)
		}
	}
}

func TestSpkDefault(t *testing.T) {
	d := &daemon{cfg: &Config{AlarmCategories: map[int]bool{4: true, 1: true, 7: false}}} // nil = 전체
	if s := d.spkDefault(nil); s != "1,4" {
		t.Errorf("%q", s)
	}
	// 구분이 정해진 사람 (Guest / Operator) = 첫 줄
	for _, c := range []struct {
		v    ViewDef
		want string
	}{{ViewDef{Key: "b", Cats: []int{2, 1}}, "2"}, {ViewDef{Key: "w", World: true}, "world"}} {
		if s := d.spkDefault(&c.v); s != c.want {
			t.Errorf("%v : %q (기대 %q)", c.v, s, c.want)
		}
	}
}

// 펼친 근거 : 점수 + 합계, 점수 수가 다르면 (DB 이력 / 11-25 전 건) 점수 없이
func TestReasonLines(t *testing.T) {
	r := reasonLines([]string{"RPKI invalid (origin 다름) : VRP x", "과거 BGP : ..", "IRR 덮는 route 객체 없음"}, "80 -60 0")
	// 11-27 : 옛 순서 (RPKI, BGP, IRR) 도 중요도 순 (BGP, RPKI, IRR) 으로, 점수는 글을 따라감
	if r.Total != "20" || r.Lines[0].Score != "-60" || r.Lines[1].Score != "+80" || r.Lines[2].Score != "0" || r.Lines[0].Text != "과거 BGP : .." {
		t.Errorf("점수 : %+v", r)
	}
	if got := reasonOrder([]string{"IRR 덮는 route 객체 없음", "RPKI valid", "과거 BGP : ..", "White List x", "감시 대역 오류 x"}); strings.Join(got, ",") != "White List x,감시 대역 오류 x,과거 BGP : ..,RPKI valid,IRR 덮는 route 객체 없음" {
		t.Errorf("짧은 표시 순서 : %v", got)
	}
	for _, sc := range []string{"", "80", "80 x 0"} {
		if r := reasonLines([]string{"a", "b", "c"}, sc); r.Total != "" || r.Lines[0].Score != "" || r.Lines[2].Text != "c" {
			t.Errorf("%q : %+v", sc, r)
		}
	}
}

// 11-25 판 전에 열린 건 (근거 점수 없음) : 스냅숏이 끝나고 RPKI 가 있으면 한 번 다시 판정해 점수를 채움 (무중단 판 올리기 = 스냅숏 없음)
func TestBackfillScores(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	buf := make([]string, 0, maxFields)
	for _, set := range []map[int]string{{16: "64509", 14: " 64502 64509"}, {10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"}} {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	want := map[netip.Prefix]string{}
	for _, e := range d.es.open {
		want[e.Prefix], e.RScore = e.RScore, "" // 옛 판의 건 꼴
	}
	d.st.Snapshot = true
	d.backfillScores()
	if d.rescored {
		t.Fatal("스냅숏 중에는 하지 않아야 함")
	}
	d.st.Snapshot, d.st.SnapshotEnd = false, time.Now()
	d.backfillScores()
	for _, e := range d.es.open {
		if e.RScore == "" || e.RScore != want[e.Prefix] {
			t.Errorf("%v : 점수 %q, 바람 %q", e.Prefix, e.RScore, want[e.Prefix])
		}
		if r := reasonLines(e.Reasons, e.RScore); r.Total != strconv.Itoa(e.Score) {
			t.Errorf("%v : 합 %s != 점수 %d", e.Prefix, r.Total, e.Score)
		}
	}
	if !d.rescored {
		t.Error("한 번 한 뒤 rescored")
	}
}

// 11-27 사용자 : 다시 판정에서 의심 아니게 된 건 (event_level 을 올림 등) 은 닫음 (전에는 다음 update 까지 그대로). 감시 대역 건은 점수와 상관없이 남음
func TestEndWhyName(t *testing.T) {
	for why, want := range map[string]string{"recv:1234": "Origin AS1234 로 수신", "rescore": "다시 판정 (의심 아님)", "normal": "의심 아닌 경로 수신", "del": "경로 철회", "x": "x"} {
		if got := endWhyName(why, "ko"); got != want {
			t.Errorf("%s : %q", why, got)
		}
	}
}

func TestBackfillClose(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	var why []string
	d.es.OnClose = func(e *Event) { why = append(why, e.Prefix.String()+" "+e.EndWhy) }
	buf := make([]string, 0, maxFields)
	for _, set := range []map[int]string{{16: "64509", 14: " 64502 64509"}, {10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"}} {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	if d.es.Len() != 2 {
		t.Fatalf("열린 건 %d", d.es.Len())
	}
	d.es.MinLevel = rankHigh + 1 // 감시 대역 밖 문턱을 올림 (어떤 등급도 못 넘음)
	d.st.SnapshotEnd = time.Now()
	d.backfillScores()
	if d.es.Len() != 1 || len(why) != 1 || why[0] != "198.51.100.0/23 rescore" {
		t.Errorf("남은 건 %d, 닫힘 %v", d.es.Len(), why)
	}
	for _, e := range d.es.open {
		if !e.Watch {
			t.Errorf("감시 대역 건이 닫힘 : %+v", e)
		}
	}
}

// 이력 화면 : (prefix, origin) 묶음 표 / 묶음 하나의 줄 표가 틀대로 나오는지 (DB 없이 data 로)
func TestWebHistoryGroups(t *testing.T) {
	d := &daemon{cfg: &Config{Lang: "ko"}} // 시험 요청은 브라우저 언어가 없음 = 한국어로
	do := func(data map[string]any) string {
		w := httptest.NewRecorder()
		d.render(w, httptest.NewRequest("GET", "/history", nil), "history", "hist", data)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	row := histRow{susRow: susRow{Prefix: "203.0.113.0/24", Origin: "AS64509", OriginNum: 64509, Routers: "2", Peers: 3, Score: 120, Level: "high",
		Reasons: []string{"REG Mismatch"}, First: "2026-11-01 00:00:00", Dur: "3 일 0 시간", WCols: true, Cat: 1}, End: "2026-11-04 00:00:00", Why: "경로 철회, peer down"}
	alert, real := row, row
	alert.Kind, real.Kind, real.End = "alert", "real", ""
	realw := real // 이력 화면에서 넣은 국제 줄 = 근거 있음 (11-30), nms 에서 옮긴 줄 = 근거 없음
	real.Reasons = nil
	realw.Cat, realw.Reasons = 0, []string{"과거 BGP : 지난 6 일 다른 origin : 203.0.113.0/24 AS64510 (지금 있음, peer 29). AS64509 는 처음"}
	b := do(map[string]any{"K": "alert", "Table": histTable{Kind: "alert", Total: 1, Lines: 3, Pages: 1, Page: 1, Rows: []histRow{alert}}})
	if strings.Contains(b, "<th>점수</th>") || strings.Contains(b, ">120<") { // 11-27 사용자 : 모든 화면 점수 없음
		t.Error("alert 묶음에 점수")
	}
	for _, s := range []string{"건 3 줄", `href="/history?k=alert&pr=203.0.113.0%2f24&as=64509"`, ">기간</th>", "경로 철회, peer down", `<td colspan="14">`} {
		if !strings.Contains(b, s) {
			t.Errorf("alert 묶음 : %q 없음", s)
		}
	}
	// 11-27 사용자 : 닫힌 국제 의심 = 국제 화면 (/suspects) 아래 표 (페이지 = wp), 묶음 하나는 /history?k=world&pr=..
	world := row
	world.Kind, world.WCols, world.Cat, world.Ep = "world", false, 0, 7
	w := httptest.NewRecorder()
	d.render(w, httptest.NewRequest("GET", "/suspects", nil), "suspects", "sus-4", map[string]any{"V": "4",
		"Closed": histTable{Title: "종료된 하이제킹", Kind: "world", Total: 1, Lines: 3, Pages: 2, Page: 1, PKey: "wp", Next: "/suspects?v=4&wp=1", Rows: []histRow{world}}})
	for _, s := range []string{"종료된 하이제킹</span>", `href="/history?k=world&pr=203.0.113.0%2f24&as=64509&ep=7"`, ">종료</th>", "경로 철회, peer down", `data-k="wp"`, `href="/suspects?v=4&as=64509" title="이 AS 의 의심 건만">AS64509</a>`} {
		if !strings.Contains(w.Body.String(), s) {
			t.Errorf("국제 닫힌 표 : %q 없음", s)
		}
	}
	if b := w.Body.String(); strings.Contains(b, "<th>감시 Prefix</th>") || !strings.Contains(b, `<td colspan="12">`) || !strings.Contains(b, "<th>피해 AS</th>") {
		t.Error("국제 닫힌 표 : 감시 대역 칸이 남음")
	}
	b = do(map[string]any{"K": "real", "Table": histTable{Kind: "real", Total: 1, Lines: 3, Pages: 1, Page: 1, Rows: []histRow{real}}})
	for _, s := range []string{`href="/history?k=real&cat=1&pr=203.0.113.0%2f24&as=64509"`, "<th>출처</th>", "진행 중"} {
		if !strings.Contains(b, s) {
			t.Errorf("real 묶음 : %q 없음", s)
		}
	}
	if strings.Contains(b, "<th>점수</th>") || strings.Contains(b, `class="rx"`) || !strings.Contains(b, "<th>등록 AS</th>") {
		t.Error("real 묶음 (nms) 에 점수 / 근거")
	}
	b = do(map[string]any{"K": "real", "Table": histTable{Kind: "real", Head: "realw", Total: 1, Lines: 3, Pages: 1, Page: 1, Rows: []histRow{realw}}})
	for _, s := range []string{"<th>피해 AS</th>", `<td class="tm">AS64510</td>`, `class="rx"`, `colspan="12"`, "tagbtn"} {
		if !strings.Contains(b, s) {
			t.Errorf("국제 real 묶음 : %q 없음", s)
		}
	}
	if strings.Contains(b, "<th>감시 Prefix</th>") || strings.Contains(b, "<th>이름</th>") {
		t.Error("국제 real 묶음 : 감시 대역 칸이 남음")
	}
	b = do(map[string]any{"K": "real", "Pr": "203.0.113.0/24", "AS": uint32(64509), "Back": "/history?k=real&cat=0&v=",
		"Detail": webTable{Kind: "real", Total: 1, Pages: 1, Page: 1, Rows: []webRow{{Prefix: "203.0.113.0/24", Origin: "AS64509", Cat: 1}}},
		"Graph":  pathGraph([]graphRow{{64509, "64502 64509"}, {64509, "64503 64509"}}, func(string) string { return "" }, "ko"), "GraphN": 2})
	for _, s := range []string{"의 이력 줄", ">묶음으로</a>", "이 묶음의 이력 줄 2건", "<svg", `href="/prefix?cat=1&pr=203.0.113.0%2f24&as=64509"`, "총 1 줄"} {
		if !strings.Contains(b, s) {
			t.Errorf("묶음 하나 : %q 없음", s)
		}
	}
}

// 피해 AS = New Origin 근거의 덮는 이력 다른 origin (11-27)
func TestVictimAS(t *testing.T) {
	for want, rs := range map[string][]string{
		"AS64505":           {"RPKI Notfound", "과거 BGP : 지난 3 일 다른 origin : 198.18.47.0/24 AS64505. AS64506 는 새 origin (2026-11-26 12:00 부터 17 시간, known 24 시간 미만)"},
		"AS1, AS2":          {"과거 BGP : 지난 30 일 다른 origin : 10.0.0.0/8 AS2, 10.1.0.0/16 AS2, 10.1.0.0/16 AS1. AS9 는 처음"},
		"AS4, AS3, AS2 외 1": {"과거 BGP : 지난 30 일 다른 origin : 10.0.0.0/8 AS1, 10.0.0.0/9 AS2, 10.0.0.0/10 AS3, 10.0.0.0/11 AS4. AS9 는 처음"},
		"-":                 {"과거 BGP : 지난 3 일 다른 origin : 10.0.0.0/8 AS1. AS9 는 known 미만 (RPKI valid 라 새 origin 아님)"},
	} {
		if got := victimAS(rs, "ko"); got != want {
			t.Errorf("%q (기대 %q)", got, want)
		}
	}
	if got := victimAS(nil, "ko"); got != "-" {
		t.Errorf("빈 근거 : %q", got)
	}
}

// Well Known 하이제킹 = [judge] well_known 의 (origin, 피해 AS) 쌍 (12-01)
func TestWellKnown(t *testing.T) {
	wk, err := parseWellKnown("64050:398478, AS1:AS2")
	if err != nil || len(wk) != 2 {
		t.Fatal(wk, err)
	}
	for _, bad := range []string{"64050", "x:1", "1:"} {
		if _, err := parseWellKnown(bad); err == nil {
			t.Errorf("%q 가 통과", bad)
		}
	}
	d := &daemon{cfg: &Config{WellKnown: wk}}
	rs := []string{"과거 BGP : 지난 7 일 다른 origin : 149.120.128.0/19 AS398478 (지금 있음, peer 23), 149.120.153.118/32 AS398478 (사라짐 : 2026-11-29 13:00 ~ 14:00 사이). AS64050 는 새 origin (2026-11-27 20:19 부터 6 시간, known 24 시간 미만)"}
	if !d.wellKnown(64050, rs) {
		t.Error("64050 -> 398478 이 Well Known 아님")
	}
	if d.wellKnown(64051, rs) || d.wellKnown(64050, nil) {
		t.Error("다른 origin / 근거 없음이 Well Known")
	}
	want := ` AND NOT ((watch = 0 AND origin = 1 AND reasons REGEXP '(다른 origin : [^\\n]* AS2([ ,(][^\\n]*)?[.] AS1 는 (새 origin|처음))|(other origins in the last [0-9]+ days: [^\\n]* AS2([ ,(][^\\n]*)?[.] AS1 is (a new origin|new)([^a-z]|$))') OR ` +
		`(watch = 0 AND origin = 64050 AND reasons REGEXP '(다른 origin : [^\\n]* AS398478([ ,(][^\\n]*)?[.] AS64050 는 (새 origin|처음))|(other origins in the last [0-9]+ days: [^\\n]* AS398478([ ,(][^\\n]*)?[.] AS64050 is (a new origin|new)([^a-z]|$))'))`
	if got := d.wkSQL(); got != want {
		t.Errorf("wkSQL\n%s\n%s", got, want)
	}
	if got := (&daemon{cfg: &Config{}}).wkSQL(); got != "" {
		t.Errorf("설정 없음 : %q", got)
	}
}

// 구분 영어 이름 = 설정 [http] category_en.<n> (11-28 : 코드 사전에서 뺌) = English 화면의 구분 이름 (없으면 한국어 이름, 이름도 없으면 "Category n")
func TestI18nCategoryEN(t *testing.T) {
	cf := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(cf, []byte("[http]\ncategory.1 = 우리망+\ncategory_en.1 = Our net\ncategory_en.2 = 이름 없는 구분\n"), 0o644)
	cfg, err := LoadConfig(cf)
	if err != nil || cfg.CategoryEN[1] != "Our net" {
		t.Fatalf("%v %v", err, cfg.CategoryEN)
	}
	d := &daemon{cfg: cfg}
	for _, c := range []struct {
		cat        int
		lang, want string
	}{{1, "en", "Our net"}, {1, "ko", "우리망+"}, {2, "en", "Category 2"}, {2, "ko", "구분 2"}} {
		if got := d.categoryName(c.cat, c.lang); got != c.want {
			t.Errorf("%d %s : %q", c.cat, c.lang, got)
		}
	}
}

// histPick : 이력 묶음 표의 고르기 칸 (넣기 = 닫힌 묶음만, 빼기 = 이 화면이 넣은 묶음만)
func TestHistPick(t *testing.T) {
	r := func(kind, end, why string) histRow {
		var h histRow
		h.Prefix, h.OriginNum, h.Kind, h.End, h.Why, h.Ep = "103.91.250.0/24", 133296, kind, end, why, 7
		return h
	}
	tb := histTable{Kind: "world", Rows: []histRow{r("world", "2026-11-30 16:47:23", ""), r("world", "", "")}}
	histPick(&tb, "world")
	if tb.Pick != "add" || tb.PickCat != "world" || tb.Rows[0].Pick != "world 103.91.250.0/24 133296 7" || tb.Rows[1].Pick != "" || !tb.Rows[1].PickCol {
		t.Fatalf("넣기 : %+v", tb)
	}
	tb = histTable{Kind: "real", Rows: []histRow{r("real", "x", "hijackwatch · 메모"), r("real", "x", "nms"), r("real", "x", "nms · hijackwatch")}}
	histPick(&tb, "1")
	if tb.Pick != "del" || tb.Rows[0].Pick != "103.91.250.0/24 133296" || tb.Rows[1].Pick != "" || tb.Rows[2].Pick != "" {
		t.Fatalf("빼기 : %+v", tb)
	}
}

// hgtable : 고르기 양식 (칸 값, 국제 펼침 줄 colspan 13)
func TestHgtablePick(t *testing.T) {
	var h histRow
	h.Prefix, h.OriginNum, h.Kind, h.End, h.Ep = "103.91.250.0/24", 133296, "world", "2026-11-30 16:47:23", 7
	tb := histTable{Kind: "world", Rows: []histRow{h}}
	histPick(&tb, "world")
	var b strings.Builder
	if err := webTmpl.ExecuteTemplate(&b, "hgtable", tb); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, w := range []string{`action="/history"`, `value="real_add"`, `name="cat" value="world"`, `value="world 103.91.250.0/24 133296 7"`, `colspan="13"`} {
		if !strings.Contains(s, w) {
			t.Errorf("%s 없음", w)
		}
	}
}
