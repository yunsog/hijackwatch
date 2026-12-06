// SPDX-License-Identifier: Apache-2.0

package main

// 기존 nms 하이제킹 화면 기능 시험 : AS 에 메일 대상 / 글, AS Path 그래프, 응급 조치 틀, AS 이름, 예외 다시 보기

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 메일 대상 : origin (소유 AS 아님, 공인) 먼저, 그다음 경로에 나온 순서 (소유 / origin / 사설 / 겹침 뺌)
func TestNotifyTargets(t *testing.T) {
	wp := netip.MustParsePrefix("198.18.0.0/16")
	ev := func(origin uint32, path, first string) Event {
		return Event{Prefix: netip.MustParsePrefix("198.18.127.28/32"), Origin: origin, Path: path, First: first,
			WatchPrefix: wp, WatchAS: 1004, WatchDescr: "EXAMPLE"}
	}
	evs := []Event{
		ev(1001, " 1002 1001", "2026-11-24 07:00:14.000000"),
		ev(1001, " 1003 1001", "2026-11-24 07:00:15.000000"),
		ev(1001, " 1003 64512 1004 1001", "2026-11-24 07:00:16.000000"), // 사설 / 소유 AS 는 빠짐
	}
	info := notifyInfo{Prefix: "198.18.127.28/32", Company: "Example Networks", Sign: "NOC"}
	got := notifyTargets(evs, &info)
	want := []string{"origin 1001", "transit 1002", "transit 1003"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, g := range got {
		if s := g.Role + " " + strings.TrimPrefix(asText(g.AS), "AS"); s != want[i] {
			t.Errorf("%d : %s / %s", i, s, want[i])
		}
	}
	subj, o, tr := notifyTexts(info)
	for _, s := range []string{"[BGP Hijack] Unauthorized announcement of 198.18.127.28/32 - AS{asn}"} {
		if subj != s {
			t.Errorf("제목 %q", subj)
		}
	}
	for _, w := range []string{"originating the prefix 198.18.127.28/32", "registered to AS1004 (EXAMPLE)", "Legitimate prefix   : 198.18.0.0/16",
		"Unauthorized origin : AS1001", "First detected      : 2026-11-24 16:00:14 (KST", "    1002 1001\n    1003 1001", "NOC\nExample Networks"} {
		if !strings.Contains(o, w) {
			t.Errorf("origin 글에 %q 없음", w)
		}
	}
	if !strings.Contains(tr, "Please BLOCK (filter) this announcement from AS1001") {
		t.Error("transit 글")
	}
	if isPublicASN(64512) || isPublicASN(23456) || !isPublicASN(1004) || !isPublicASN(131072) || isPublicASN(4200000000) {
		t.Error("isPublicASN")
	}
	if !isRegistry("hostmaster@nic.or.kr") || isRegistry("abuse@example.net") {
		t.Error("isRegistry")
	}
	var found []string
	rdapEmails(map[string]any{"entities": []any{map[string]any{"roles": []any{"registrant"}, "entities": []any{
		map[string]any{"roles": []any{"abuse"}, "vcardArray": []any{"vcard", []any{[]any{"fn", map[string]any{}, "text", "x"}, []any{"email", map[string]any{}, "text", " Abuse@Example.NET "}}}},
	}}}}, &found)
	if len(found) != 1 || found[0] != "abuse@example.net" {
		t.Errorf("rdap %v", found)
	}
}

// 그래프 : origin 왼쪽, 같은 AS 는 한 번 (prepend), 순환 선은 열 계산에서 뺌, 건너뛰는 선은 빈 자리
func TestPathGraph(t *testing.T) {
	rows := []graphRow{
		{Origin: 64509, Path: " 64501 64501 64502 64509"},
		{Origin: 64509, Path: " 64503 64509"},
		{Origin: 64509, Path: " 64502 64503 64509"}, // 64509 -> 64503 -> 64502 : 64502 는 2 hop
	}
	svg := string(pathGraph(rows, func(a string) string { return "N" + a }, "ko"))
	for _, w := range []string{"AS64509", "AS64501", "N64502", "Origin · 3건 관측", "2 hop · 2건 관측", "수신 1건", `class="g-node origin"`, "3 hop"} {
		if !strings.Contains(svg, w) {
			t.Errorf("그래프에 %q 없음", w)
		}
	}
	if strings.Count(svg, "<path ") != 5 { // 64509-64502, 64502-64501, 64509-64503, 64503-64502 (64509-64503 은 한 줄)
		t.Logf("%s", svg)
	}
	if pathGraph(nil, nil, "ko") != "" {
		t.Error("빈 그래프")
	}
	// 순환 : a->b 와 b->a 가 모두 있어도 끝남
	if s := pathGraph([]graphRow{{Origin: 1, Path: " 2 3 1"}, {Origin: 1, Path: " 3 2 1"}}, func(string) string { return "" }, "ko"); !strings.Contains(string(s), "AS3") {
		t.Error("순환")
	}
}

// 응급 조치 : 반으로 나누기 (/32 = 자기 둘), 틀 결과 해석, 틀 없음 / IPv6 = 없음
func TestMitigation(t *testing.T) {
	cases := map[string]string{"10.0.0.0/8": "10.0.0.0/9 10.128.0.0/9", "192.0.2.0/24": "192.0.2.0/25 192.0.2.128/25",
		"192.0.2.7/32": "192.0.2.7/32 192.0.2.7/32", "0.0.0.0/0": "0.0.0.0/1 128.0.0.0/1"}
	for p, w := range cases {
		if g := strings.Join(halves(netip.MustParsePrefix(p)), " "); g != w {
			t.Errorf("%s : %s / %s", p, g, w)
		}
	}
	dir := t.TempDir()
	ex, _ := os.ReadFile("deploy/mitigation.example.tmpl")
	os.WriteFile(filepath.Join(dir, "category1.tmpl"), ex, 0o644)
	m, err := mitigation(dir, 1, netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || m == nil {
		t.Fatal(m, err)
	}
	if m.Title == "" || len(m.Blocks) != 3 || m.Blocks[2].Kind != "cfg" ||
		m.Blocks[2].Text != "router static\n address-family ipv4 unicast\n  192.0.2.0/25 Null0 tag 65000\n  192.0.2.128/25 Null0 tag 65000\n" {
		t.Errorf("%+v", m)
	}
	if m, _ := mitigation(dir, 2, netip.MustParsePrefix("192.0.2.0/24")); m != nil {
		t.Error("틀 없는 level")
	}
	if m, _ := mitigation(dir, 1, netip.MustParsePrefix("2001:db8::/32")); m != nil {
		t.Error("IPv6")
	}
	if _, err := parseMitig("#cfg x\nabc\n"); err == nil {
		t.Error("#end 없음")
	}
	if _, err := parseMitig("모르는 줄\n"); err == nil {
		t.Error("모르는 줄")
	}
}

// AS 이름 : asn.txt 의 이름을 " - " 빼고 22 글자로 > "AS<번호>"
func TestASNames(t *testing.T) {
	dir := t.TempDir()
	af := filepath.Join(dir, "asn.txt")
	os.WriteFile(af, []byte("1004 EXAMPLE-AS - Example, ZZ\n64501 VERY-LONG-HANDLE-NAME-AS-XYZ - Example, ZZ\n28 DFVLR-SYS Deutsches Zentrum fuer Luft- und Raumfahrt e.V., DE\n173 NTTECL-AS - Nippon Telegraph, JP\n64510 AS64510 - Foo Corp, ZZ\n645 AS6450 Bar, ZZ\n틀린 줄\n"), 0o644)
	a, err := LoadASNames(af)
	if err != nil {
		t.Fatal(err)
	}
	if a.Short(1004) != "EXAMPLE-AS Example" || a.Short(64501) != "VERY-LONG-HANDLE-NAM.." || a.Short(64502) != "AS64502" {
		t.Errorf("%q %q %q", a.Short(1004), a.Short(64501), a.Short(64502))
	}
	if a.Short(28) != "DFVLR-SYS Deutsches .." || a.Short(173) != "NTTECL-AS Nippon Tel.." || a.Len() != 6 {
		t.Errorf("%q %q %d", a.Short(28), a.Short(173), a.Len())
	}
	if a.Short(64510) != "Foo Corp" || a.Short(645) != "AS6450 Bar" {
		t.Errorf("%q %q", a.Short(64510), a.Short(645))
	}
	var nilA *ASNames
	if nilA.Short(1) != "AS1" || nilA.Len() != 0 {
		t.Error("nil")
	}
	if b, err := LoadASNames(filepath.Join(dir, "없음")); err != nil || b == nil {
		t.Error("파일 없음 = 빈 표", err)
	}
}

// 예외 다시 보기 : 목록에 예외가 생기면 / 없어지면 열린 건의 표시와 근거 글이 바뀜
func TestRewhite(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), routerNames: map[netip.Addr]string{}}
	buf := make([]string, 0, maxFields)
	r, _ := ParseRoute(mkLine(map[int]string{16: "64509", 14: " 64502 64509"}), buf)
	v := j.Check(&r)
	d.es.Route(&r, &v)
	var e *Event
	for _, x := range d.es.open {
		e = x
	}
	if e == nil || !e.Watch || e.White {
		t.Fatalf("%+v", e)
	}
	w := &Watch{reg: j.watch.reg}
	w.white.Add(netip.MustParsePrefix("203.0.113.0/24"), WatchEntry{Prefix: netip.MustParsePrefix("203.0.113.0/24"), AS: 64509, Descr: "새 예외"})
	j.watch = w
	score0 := e.Score // 감시 대역 오류 100 + RPKI invalid 80
	if n := d.rewhite(); n != 1 || !e.White || !strings.Contains(strings.Join(e.Reasons, "|"), "White List 203.0.113.0/24 AS64509 (새 예외)") {
		t.Errorf("등록 : %d %v %v", n, e.White, e.Reasons)
	}
	// 11-26 : White List = -100, 점수 / 등급 / 근거 점수도 같이
	if r := reasonLines(e.Reasons, e.RScore); e.Score != score0+scoreWhite || e.Level != levelFor(e.Score, false) || r.Total != strconv.Itoa(e.Score) {
		t.Errorf("등록 점수 : %d %s %q", e.Score, e.Level, e.RScore)
	}
	j.watch = &Watch{reg: j.watch.reg}
	if n := d.rewhite(); n != 1 || e.White || strings.Contains(strings.Join(e.Reasons, "|"), "White List ") {
		t.Errorf("삭제 : %d %v %v", n, e.White, e.Reasons)
	}
	if r := reasonLines(e.Reasons, e.RScore); e.Score != score0 || e.Level != "mid" || r.Total != strconv.Itoa(score0) {
		t.Errorf("삭제 점수 : %d %s %q", e.Score, e.Level, e.RScore)
	}
	if n := d.rewhite(); n != 0 {
		t.Error("바뀐 것 없음")
	}
	// 11-27 사용자 : 하이제킹 규칙 (high) 건은 예외 표시가 바뀌어도 high 그대로 (규칙은 REG / White 와 상관없음)
	e.Level = "high"
	w.white.Add(netip.MustParsePrefix("203.0.113.0/24"), WatchEntry{Prefix: netip.MustParsePrefix("203.0.113.0/24"), AS: 64509, Descr: "새 예외"})
	j.watch = w
	if n := d.rewhite(); n != 1 || !e.White || e.Level != "high" {
		t.Errorf("high 건 예외 : %d %v %s", n, e.White, e.Level)
	}
}

// 실제 하이제킹 이력 가져오기 : 파일 한 줄 -> 값 (KST -> UTC, 2000-01-01 = 없음), 틀린 줄
func TestIncidentArgs(t *testing.T) {
	kst := time.FixedZone("KST", 9*3600)
	line := "198.51.100.0/24\t64504\tEXAMPLE-AS..\t192.0.2.49\tR1\t192.0.2.153\t64501\tExample Peer\t 64501 64502 64503 64504\t198.51.100.0/22\t64500\t우리망\t1\t2025-03-03 19:41:32\t2025-03-03 20:16:53\t2000-01-01 00:00:00"
	a, ok := incidentArgs(strings.Split(line, "\t"), "nms", kst)
	if !ok || len(a) != 19 {
		t.Fatalf("%v %v", ok, a)
	}
	if a[1] != "198.51.100.0/24" || a[4] != uint64(64504) || a[11] != "64501 64502 64503 64504" || a[15] != 1 || a[18] != nil {
		t.Errorf("%v", a)
	}
	if st := a[16].(time.Time); !st.Equal(time.Date(2025, 3, 3, 10, 41, 32, 0, time.UTC)) {
		t.Errorf("시작 %v", st)
	}
	if _, ok := incidentArgs([]string{"x"}, "nms", kst); ok {
		t.Error("칸 수")
	}
	bad := strings.Split(line, "\t")
	bad[13] = "2000-01-01 00:00:00"
	if _, ok := incidentArgs(bad, "nms", kst); ok {
		t.Error("시작 시각 없음")
	}
}
