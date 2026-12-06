// SPDX-License-Identifier: Apache-2.0

package main

// judge_test.go : 줄 해석, prefix 표, RPKI 판정, 감시 목록, 설정, 판정기 시험 (값은 문서용 AS / 주소)

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mkLine : unicast_prefix 32 칸 줄 만들기 (바꿀 칸만 줌)
func mkLine(set map[int]string) string {
	f := make([]string, 32)
	f[0], f[4], f[7], f[8], f[9] = "add", "192.0.2.1", "198.51.100.1", "64501", "2026-11-23 12:00:00.000000"
	f[10], f[11], f[12], f[14], f[15], f[16] = "203.0.113.0", "24", "1", " 64501 64502", "2", "64502"
	for i, v := range set {
		f[i] = v
	}
	return strings.Join(f, "\t")
}

func TestParseRoute(t *testing.T) {
	buf := make([]string, 0, maxFields)
	r, err := ParseRoute(mkLine(nil), buf)
	if err != nil || !r.Add || r.Origin != 64502 || !r.OriginOK || r.PathLen != 2 || r.Prefix.String() != "203.0.113.0/24" {
		t.Fatalf("기본 줄 : %+v %v", r, err)
	}
	r, _ = ParseRoute(mkLine(map[int]string{16: "{64510,64511}"}), buf)
	if r.Origin != 64511 || r.OriginOK {
		t.Errorf("AS_SET 둘 : %d %v", r.Origin, r.OriginOK)
	}
	r, _ = ParseRoute(mkLine(map[int]string{10: "203.0.113.7"}), buf)
	if r.Prefix.String() != "203.0.113.0/24" {
		t.Errorf("호스트 비트 : %v", r.Prefix)
	}
	r, err = ParseRoute(mkLine(map[int]string{0: "del", 14: "", 15: "", 16: ""}), buf)
	if err != nil || r.Add {
		t.Errorf("del : %+v %v", r, err)
	}
	for _, bad := range []string{"add\t1\t2", mkLine(map[int]string{0: "x"}), mkLine(map[int]string{11: "33"}),
		mkLine(map[int]string{8: "AS1"}), mkLine(map[int]string{16: "{}"})} {
		if _, err := ParseRoute(bad, buf); err == nil {
			t.Errorf("오류여야 함 : %.60q", bad)
		}
	}
	if _, err := ParseRoute(strings.Repeat("\t", maxFields+1), buf); err == nil {
		t.Error("칸 수 초과가 오류가 아님")
	}
	// IPv4 / IPv6 unicast 만 (12 번 칸 isIPv4 = "1" / "0", 주소 종류와 같아야 함, 멀티캐스트 / zone 은 안 받음)
	if r, err := ParseRoute(mkLine(map[int]string{10: "2001:db8::", 11: "32", 12: "0"}), buf); err != nil || r.Prefix.String() != "2001:db8::/32" {
		t.Errorf("IPv6 unicast : %v %v", r.Prefix, err)
	}
	if _, err := ParseRoute(mkLine(map[int]string{0: "del", 10: "198.51.100.0", 11: "24", 12: "1", 14: "", 15: "", 16: ""}), buf); err != nil {
		t.Errorf("del : %v", err)
	}
	for name, set := range map[string]map[int]string{
		"IPv6 인데 isIPv4 = 1": {10: "2001:db8::", 11: "32"},
		"IPv4 인데 isIPv4 = 0": {12: "0"},
		"isIPv4 칸이 비어 있음":    {12: ""},
		"isIPv4 칸이 숫자 아님":    {12: "true"},
		"IPv4 멀티캐스트":         {10: "224.0.0.0", 11: "4"},
		"IPv6 멀티캐스트":         {10: "ff02::", 11: "16", 12: "0"},
		"zone 이 붙은 주소":       {10: "fe80::", 11: "64", 12: "0"}, /* zone 은 아래에서 */
		"IPv4-mapped":        {10: "::ffff:203.0.113.0", 11: "120", 12: "0"},
	} {
		if name == "zone 이 붙은 주소" {
			set[10] = "fe80::1%eth0"
		}
		if _, err := ParseRoute(mkLine(set), buf); err == nil {
			t.Errorf("오류여야 함 : %s", name)
		}
	}
}

func TestPathHas(t *testing.T) {
	path := " 64501 {64510,64511} (64520) 4200000000"
	for as, want := range map[uint32]bool{64501: true, 64511: true, 64520: true, 4200000000: true, 6450: false, 1: false} {
		if PathHas(path, as) != want {
			t.Errorf("PathHas %d", as)
		}
	}
}

func TestPfxTable(t *testing.T) {
	var tb PfxTable[int]
	at := func(p string) []int {
		var out []int
		tb.Each(netip.MustParsePrefix(p), func(v int) bool { out = append(out, v); return true })
		return out
	}
	tb.Add(netip.MustParsePrefix("10.0.0.0/8"), 1)
	tb.Add(netip.MustParsePrefix("10.1.0.0/16"), 2)
	tb.Add(netip.MustParsePrefix("10.1.0.0/16"), 3) // 둘째 값 = more 로
	tb.Add(netip.MustParsePrefix("10.1.0.0/16"), 4)
	tb.Add(netip.MustParsePrefix("2001:db8::/32"), 5)
	q, ok := tb.Longest(netip.MustParsePrefix("10.1.2.0/24"))
	if vs := at("10.1.0.0/16"); !ok || q.String() != "10.1.0.0/16" || len(vs) != 3 || vs[0] != 2 || vs[2] != 4 {
		t.Fatalf("Longest / Each : %v %v", q, vs)
	}
	var cov []int
	tb.Covering(netip.MustParsePrefix("10.1.2.0/24"), func(_ netip.Prefix, v int) bool { cov = append(cov, v); return true })
	if len(cov) != 4 || cov[0] != 1 {
		t.Errorf("Covering (짧은 것부터) : %v", cov)
	}
	if _, ok := tb.Longest(netip.MustParsePrefix("11.0.0.0/24")); ok {
		t.Error("덮는 것 없는데 찾음")
	}
	if _, ok := tb.Longest(netip.MustParsePrefix("10.0.0.0/7")); ok {
		t.Error("더 짧은 prefix 가 덮임")
	}
	for _, v := range []int{3, 2} { // 둘 지우면 하나 남음 = one 으로 돌아감
		if !tb.Remove(netip.MustParsePrefix("10.1.0.0/16"), func(x int) bool { return x == v }) {
			t.Errorf("Remove %d", v)
		}
	}
	if vs := at("10.1.0.0/16"); len(vs) != 1 || vs[0] != 4 || tb.Len() != 3 {
		t.Errorf("Remove 뒤 : %v, %d", vs, tb.Len())
	}
	if tb.Remove(netip.MustParsePrefix("10.1.0.0/16"), func(x int) bool { return x == 9 }) {
		t.Error("없는 값을 지움")
	}
	if q, ok := tb.Longest(netip.MustParsePrefix("2001:db8:1::/48")); !ok || q.String() != "2001:db8::/32" {
		t.Errorf("IPv6 : %v", q)
	}
	n := 0
	tb.All(func(p netip.Prefix, v int) {
		n++
		if v == 5 && p.String() != "2001:db8::/32" || v == 1 && p.String() != "10.0.0.0/8" {
			t.Errorf("All : %v %d", p, v)
		}
	})
	if n != 3 {
		t.Errorf("All %d", n)
	}
}

func testRPKI(t *testing.T) *RPKI {
	k, err := LoadJSONDelta(strings.NewReader(`{"reset":true,"session":"1","serial":2,"announced":[
{"type":"routeOrigin","asn":"AS64501","prefix":"203.0.113.0/24","maxLength":24},
{"type":"routeOrigin","asn":"AS64502","prefix":"198.51.100.0/22","maxLength":23},
{"type":"routeOrigin","asn":"AS0","prefix":"192.0.2.0/24","maxLength":32},
{"type":"routeOrigin","asn":"AS64503","prefix":"bad","maxLength":24},
{"type":"aspa","customer":"AS64501","providers":["AS64502"]}],"withdrawn":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestValidate(t *testing.T) {
	k := testRPKI(t)
	if k.Bad != 1 {
		t.Errorf("버린 항목 %d", k.Bad)
	}
	cases := []struct {
		p    string
		as   uint32
		ok   bool
		want int
	}{
		{"203.0.113.0/24", 64501, true, RovValid},
		{"203.0.113.0/24", 64509, true, RovInvalidAS},
		{"203.0.113.0/25", 64501, true, RovInvalidLen},
		{"198.51.100.0/23", 64502, true, RovValid},
		{"198.51.101.0/24", 64502, true, RovInvalidLen},
		{"203.0.113.0/24", 64501, false, RovInvalidAS}, // AS_SET = NONE
		{"192.0.2.0/24", 0, true, RovInvalidAS},        // AS0 VRP 는 어떤 것과도 맞지 않음
		{"100.64.0.0/24", 64501, true, RovNotFound},
	}
	for _, c := range cases {
		got, _ := k.Validate(netip.MustParsePrefix(c.p), c.as, c.ok, false)
		if got != c.want {
			t.Errorf("%s AS%d : %s, 기대 %s", c.p, c.as, rovName[got], rovName[c.want])
		}
	}
}

// testJudge : 임시 감시 목록 + 설정으로 판정기
func testJudge(t *testing.T) *Judge {
	dir := t.TempDir()
	wf := filepath.Join(dir, "watch.tsv")
	os.WriteFile(wf, []byte("# 시험\nreg\t203.0.113.0/24\t64501\t1\t우리\nreg\t203.0.113.0/24\t64599\t1\t뒷줄\n"+
		"white\t203.0.113.128/25\t64509\t1\t고객 이전\n"), 0o644)
	cf := filepath.Join(dir, "c.conf")
	os.WriteFile(cf, []byte("[local]\nasn = 64500\nibgp_routers = 192.0.2.10,\n  192.0.2.11 # 둘\nblackhole = 65535:666\n[http]\nlang = ko\n[watch]\nfile = "+wf+"\n"), 0o644)
	cfg, err := LoadConfig(cf)
	if err != nil {
		t.Fatal(err)
	}
	w, err := LoadWatch(wf)
	if err != nil {
		t.Fatal(err)
	}
	return &Judge{cfg: cfg, watch: w, rpki: testRPKI(t)}
}

func TestJudge(t *testing.T) {
	j := testJudge(t)
	buf := make([]string, 0, maxFields)
	check := func(set map[int]string) Verdict {
		r, err := ParseRoute(mkLine(set), buf)
		if err != nil {
			t.Fatal(err)
		}
		return j.Check(&r)
	}
	if v := check(map[int]string{16: "64501", 14: " 64501"}); v.Score != scoreValid || v.Watch != nil {
		t.Errorf("정상 : %+v", v)
	}
	v := check(map[int]string{16: "64509", 14: " 64502 64509"})
	if v.Watch == nil || v.Watch.Descr != "우리" || v.Score != scoreWatch+scoreInvalidAS || v.Level() != "mid" {
		t.Errorf("탈취 : %+v", v)
	}
	if v := check(map[int]string{16: "64509", 14: " 64501 64509"}); v.Watch != nil {
		t.Errorf("AS_PATH 에 등록 AS 가 있으면 감시 규칙 아님 : %+v", v)
	}
	if v := check(map[int]string{10: "203.0.113.128", 11: "25", 16: "64509", 14: " 64502 64509"}); v.White == nil || v.Watch == nil {
		t.Errorf("예외 : %+v", v)
	}
	if v := check(map[int]string{21: "64500:1 65535:666"}); v.Kind != JudgeClose {
		t.Errorf("블랙홀 : %+v", v)
	}
	if v := check(map[int]string{8: "64500", 4: "192.0.2.99"}); v.Kind != JudgeSkip {
		t.Errorf("지정 밖 라우터의 내부 경로 : %+v", v)
	}
	// 65550 = 문서용 32 비트 AS (기존 규칙의 사설 범위 64496 ~ 65535 밖)
	if v := check(map[int]string{8: "64500", 4: "192.0.2.11", 16: "65550", 14: " 64502 65550"}); v.Kind != JudgeDone || v.Watch == nil {
		t.Errorf("지정 라우터의 내부 경로 : %+v", v)
	}
	if v := check(map[int]string{8: "64500", 4: "192.0.2.11", 15: "0"}); v.Kind != JudgeSkip {
		t.Errorf("내부 경로 길이 0 : %+v", v)
	}
}

func TestConfigErrors(t *testing.T) {
	dir := t.TempDir()
	for i, s := range []string{"[local]\nasn = x\n", "[local]\nasn = 1\nasn = 2\n", "[local]\nblackhole = a,\n", "asn\n"} {
		p := filepath.Join(dir, "c.conf")
		os.WriteFile(p, []byte(s), 0o644)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("%d : 오류여야 함 %q", i, s)
		}
	}
	// 11-27 사용자 : 모르는 키는 로그에만 남기고 시작 (없앤 known_long 이 남은 옛 설정 포함)
	p := filepath.Join(dir, "c.conf")
	os.WriteFile(p, []byte("[local]\nfoo = 1\nasn = 64500\n[judge]\nknown_long = 48h\n"), 0o644)
	if c, err := LoadConfig(p); err != nil || c.LocalAS != 64500 {
		t.Errorf("모르는 키 : %v", err)
	}
}

// 주소 안의 # 은 값, 빈칸 뒤 # 은 주석 + [dashboard] 바깥 화면 카드 (embed.go)
func TestConfigHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(p, []byte("# 주석\n[dashboard]\nembed.bgp.url = https://k/app#/view/x?embed=true&a=1   # 주석\nembed.bgp.cut = 40\n"+
		"embed.g.title = 그래프\nembed.g.url = http://g/d\nembed.g.role = guest\nembed.g.height = 300\n"), 0o644)
	c, err := LoadConfig(p)
	if err != nil || len(c.Embeds) != 2 {
		t.Fatalf("%v %v", c, err)
	}
	if e := c.Embeds[0]; e.URL != "https://k/app#/view/x?embed=true&a=1" || e.Title != "bgp" || e.Cut != 40 || e.Height != 180 || e.Role != roleViewer || e.Link != "" {
		t.Errorf("bgp %+v", e)
	}
	if e := c.Embeds[1]; e.Title != "그래프" || e.Role != roleGuest || e.Height != 300 {
		t.Errorf("g %+v", e)
	}
	for _, bad := range []string{"embed.x.title = a\n", "embed.x.url = ftp://a\n", "embed.x.url = http://a\nembed.x.cut = 500\n", "embed.x.url = http://a\nembed.x.role = root\n", "embed.X.url = http://a\n"} {
		os.WriteFile(p, []byte("[dashboard]\n"+bad), 0o644)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("오류여야 : %q", bad)
		}
	}
}

func TestSplitMsg(t *testing.T) {
	kind, body, err := SplitMsg("V: 1.7\nC_HASH_ID: x\nT: peer\nL: 4\nR: 1\n\nup\t1\n")
	if err != nil || kind != "peer" || body != "up\t1\n" {
		t.Fatalf("%q %q %v", kind, body, err)
	}
	if _, _, err := SplitMsg("V: 1.7\nT: peer\n"); err == nil {
		t.Error("빈 줄 없는 머리가 오류 아님")
	}
	n := 0
	EachLine("a\n\nb\n", func(string) { n++ })
	if n != 2 {
		t.Errorf("EachLine %d", n)
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// 같은 prefix 의 reg 줄 모두가 허용 AS (11-25, decisions 26). 더 긴 prefix 가 있으면 그쪽만
func TestWatchMatch(t *testing.T) {
	j := testJudge(t)
	w := j.watch
	p := mustPrefix("203.0.113.0/25")
	for _, c := range []struct {
		origin  uint32
		path    string
		allowed bool
		descr   string
	}{
		{64501, " 64501", true, "우리"},
		{64599, " 64599", true, "뒷줄"},        // 뒷줄 AS 도 허용 (예전 = 경보)
		{64509, " 64599 64509", true, "뒷줄"},  // AS_PATH 에 있음
		{64509, " 64502 64509", false, "우리"}, // 경보 = 앞 줄의 설명
	} {
		e, found, allowed := w.Match(p, c.origin, c.path)
		if !found || allowed != c.allowed || e.Descr != c.descr {
			t.Errorf("%d %q : %v %v %+v", c.origin, c.path, found, allowed, e)
		}
	}
	if _, found, _ := w.Match(mustPrefix("198.51.100.0/24"), 1, " 1"); found {
		t.Error("등록 대역 밖인데 found")
	}
}

// 덮으면 Match (11-27 사용자 : 가장 긴 것만이 아님). 예 : 10.0.0.0/8 AS1234 + 10.0.0.0/24 AS2345 가 있고 10.0.0.0/24 AS1234 가 옴
func TestCoverMatch(t *testing.T) {
	p8, p24 := mustPrefix("10.0.0.0/8"), mustPrefix("10.0.0.0/24")
	// IRR : /8 AS1234 가 덮음 = Match
	x := NewIRR([]IRRSource{{Name: "RADB"}})
	x.routes.Add(p8, IRRRoute{Origin: 1234})
	x.routes.Add(p24, IRRRoute{Origin: 2345})
	if res, ok := x.Lookup(p24, 1234); !ok || res.Match != 1 || res.Others != 1 || res.Prefix != p8 || res.Exact {
		t.Errorf("IRR : %+v", res)
	}
	if res, _ := x.Lookup(p24, 9999); res.Match != 0 || res.Others != 2 || res.Prefix != p24 {
		t.Errorf("IRR 다른 origin : %+v", res)
	}
	if got := x.DescribeOthers(p24, 9999); got != "10.0.0.0/8 AS1234 (RADB), 10.0.0.0/24 AS2345 (RADB)" {
		t.Errorf("IRR Mismatch 글 : %q", got)
	}
	// REG : /8 AS1234 가 덮음 = 정상 (Mismatch 아님), 둘 다 아니면 Mismatch + 가장 긴 등록 대역의 줄
	w := &Watch{}
	w.reg.Add(p8, WatchEntry{Prefix: p8, AS: 1234, Category: 1})
	w.reg.Add(p24, WatchEntry{Prefix: p24, AS: 2345, Category: 2})
	if _, found, ok := w.Match(p24, 1234, " 1234"); !found || !ok {
		t.Error("REG : /8 이 덮는데 Mismatch")
	}
	if e, found, ok := w.Match(p24, 9999, " 9999"); !found || ok || e.Prefix != p24 {
		t.Errorf("REG 다른 origin : %+v", e)
	}
	// BGP 이력 : /8 AS1234 가 60 시간 있었음 = /24 AS1234 도 Known, /24 AS9999 = 덮는 /8 에 다른 origin = 새 origin
	now := uint32(500000)
	h := NewHistory(now - 100)
	h.See(p8, 1234, now-1)
	id, _ := h.find(p8)
	h.ents[id].o[0].First, h.ents[id].o[0].Hours = now-60, 60
	if c := h.Cover(p24, 1234, now-720, now); !c.Seen || c.MinePfx != p8 || c.Mine.Hours != 60 || c.Others != 0 {
		t.Errorf("BGP 덮는 이력 : %+v", c)
	}
	if c := h.Cover(p24, 9999, now-720, now); c.Seen || c.Others != 1 || c.Another != 1234 {
		t.Errorf("BGP 다른 origin : %+v", c)
	}
	h.See(p24, 2345, now-1)
	if l := h.CoverOthers(p24, 9999, now-720); len(l) != 2 || l[0].Prefix != p8 || l[0].Origin != 1234 || l[1].Prefix != p24 || l[1].Origin != 2345 {
		t.Errorf("BGP 다른 origin 모두 : %v", l)
	}
	if c := h.Cover(mustPrefix("11.0.0.0/24"), 1234, now-720, now); c.Seen || c.Others != 0 {
		t.Errorf("BGP 덮는 것 없음 : %+v", c)
	}
	// 이력에 default route (옛 판 파일) 가 있어도 덮는 것으로 보지 않음 (11-27 사용자)
	h.See(mustPrefix("0.0.0.0/0"), 4134, now-1)
	if c := h.Cover(mustPrefix("11.0.0.0/24"), 4134, now-720, now); c.Seen || c.Others != 0 {
		t.Errorf("default route 이력 : %+v", c)
	}
	if l := h.CoverOthers(p24, 9999, now-720); len(l) != 2 {
		t.Errorf("default route 다른 origin : %v", l)
	}
	// 상주 모드 근거 글 : 다른 origin 이 지금 있는지 / 사라진 때 (11-28 사용자). /24 AS2345 를 peer 하나가 가짐
	id24, _ := h.find(p24)
	h.hold(id24, 0, true)
	j := &Judge{hist: h, live: true}
	r := &Route{Prefix: p24, Origin: 9999}
	gone := hourStr(now-1) + " ~ " + time.Unix(int64(now)*3600, 0).Format("15:04")
	if got, want := j.otherList(r, now-720), "10.0.0.0/8 AS1234 (gone between "+gone+"), 10.0.0.0/24 AS2345 (present now, 1 peers)"; got != want {
		t.Errorf("다른 origin 글\n%s\n%s", got, want)
	}
	if v := victimAS([]string{"과거 BGP : 지난 4 일 다른 origin : " + j.otherList(r, now-720) + ". AS9999 는 처음"}, "ko"); v != "AS2345, AS1234" {
		t.Errorf("피해 AS : %s", v)
	}
	if j.live = false; j.otherList(r, now-720) != "10.0.0.0/8 AS1234, 10.0.0.0/24 AS2345" {
		t.Errorf("replay : %s", j.otherList(r, now-720))
	}
}

// 판정 시간 표본 : On 인 Check 만 셈, Check 가 끔
func TestJudgeProf(t *testing.T) {
	j := testJudge(t)
	r := Route{Add: true, Prefix: mustPrefix("203.0.113.0/24"), Origin: 64501, OriginOK: true, Path: " 64501", PathLen: 1}
	j.Check(&r)
	j.prof.On = true
	j.Check(&r)
	j.Check(&r)
	if j.prof.N != 1 || j.prof.On {
		t.Errorf("표본 : %+v", j.prof)
	}
	if jt := judgeTimeOf(j.prof, 500000); jt.N != 1 || jt.Total != jt.REG+jt.BGP+jt.RPKI+jt.IRR || jt.Hour == "" {
		t.Errorf("평균 : %+v", jt)
	}
	if jt := judgeTimeOf(judgeProf{}, 500000); jt.N != 0 || jt.Hour != "" {
		t.Errorf("표본 없음 : %+v", jt)
	}
}

// 하이제킹 규칙 = high (11-27 사용자) : New Origin + RPKI (Invalid / Notfound) + IRR (Mismatch / None),
// RPKI Invalid Length 는 IPv4 /24, IPv6 /48 보다 상세하면 아님. 규칙 밖은 점수가 높아도 mid
func TestHijackRule(t *testing.T) {
	for _, c := range []struct {
		name   string
		newO   bool
		rov    int
		irr    string
		prefix string
		score  int
		want   string
	}{
		{"New Origin + Invalid Origin + Mismatch", true, RovInvalidAS, "conflict", "198.51.100.0/24", 330, "high"},
		{"New Origin + Invalid Origin + Match", true, RovInvalidAS, "match", "198.51.100.0/24", 260, "mid"},
		{"New Origin + Notfound + None", true, RovNotFound, "none", "198.51.100.0/24", 200, "high"},
		{"New Origin + Notfound + IRR 표 없음", true, RovNotFound, "", "198.51.100.0/24", 200, "high"},
		{"New Origin + Notfound + Match", true, RovNotFound, "match", "198.51.100.0/24", 180, "mid"},
		{"Invalid Length /24", true, RovInvalidLen, "none", "198.51.100.0/24", 260, "high"},
		{"Invalid Length /25", true, RovInvalidLen, "none", "198.51.100.0/25", 260, "mid"},
		{"Invalid Origin /25 (길이 제외는 Length 만)", true, RovInvalidAS, "none", "198.51.100.0/25", 280, "high"},
		{"IPv6 Invalid Length /48", true, RovInvalidLen, "conflict", "2001:db8::/48", 310, "high"},
		{"IPv6 Invalid Length /49", true, RovInvalidLen, "conflict", "2001:db8::/49", 310, "mid"},
		{"Unknown + Invalid Origin + Mismatch", false, RovInvalidAS, "conflict", "198.51.100.0/24", 150, "mid"},
		{"RPKI Valid", true, RovValid, "conflict", "198.51.100.0/24", 200, "mid"},
		{"Known + Notfound + None", false, RovNotFound, "none", "198.51.100.0/24", -60, ""},
	} {
		v := Verdict{NewOrigin: c.newO, ROV: c.rov, IRR: c.irr, Score: c.score}
		v.Hijack = hijackRule(&v, mustPrefix(c.prefix))
		if got := v.Level(); got != c.want {
			t.Errorf("%s : %q, 바람 %q", c.name, got, c.want)
		}
	}
	// 덮는 이력의 다른 origin 이 AS_PATH 에 있음 = 하이제킹 아님 (점수는 그대로)
	v := Verdict{NewOrigin: true, OwnerPath: true, ROV: RovInvalidAS, IRR: "conflict", Score: 330}
	if v.Hijack = hijackRule(&v, mustPrefix("198.51.100.0/24")); v.Level() != "mid" {
		t.Errorf("Owner Path : %q", v.Level())
	}
	now := uint32(500000)
	j := &Judge{hist: NewHistory(now - 100)}
	j.hist.See(mustPrefix("198.51.100.0/22"), 64500, now-1)
	r := Route{Prefix: mustPrefix("198.51.100.0/24"), Origin: 64509, Path: " 64502 64500 64509"}
	if as, ok := j.ownerInPath(&r, now-72); !ok || as != 64500 {
		t.Errorf("ownerInPath : %d %v", as, ok)
	}
	r.Path = " 64502 645001 64509" // 숫자 일부만 같은 것은 아님
	if _, ok := j.ownerInPath(&r, now-72); ok {
		t.Error("ownerInPath : 다른 AS 를 찾음")
	}
	if tag := reasonTag("AS Path 에 덮는 이력 origin AS64500 있음 (하이제킹 아님)"); tag.Label != "BGP Owner Path" {
		t.Errorf("짧은 표시 : %+v", tag)
	}
	if levelRank("high") <= levelRank("mid") || levelRank("mid") <= levelRank("low") || levelRank("low") <= levelRank("") {
		t.Error("levelRank 순서")
	}
}
