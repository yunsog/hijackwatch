// SPDX-License-Identifier: Apache-2.0

package main

// aspa_test.go : ASPA 경로 검증 (upstream / downstream (Transit), 제공자 아님, 골짜기, Tier-1, AS_SET, prepend, 짧은 경로), 근거 글 / 짧은 표시 / 순서 시험

import (
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestASPAValidate(t *testing.T) {
	k := &RPKI{aspa: map[uint32][]uint32{
		64501: {64500},        // 우리 (64500) 고객
		64502: {64501},        // 64501 이 제공자
		64503: {64501},        // 64501 이 제공자
		64512: {64511},        // 64511 이 제공자 (올라감)
		64510: {64511},        // 64511 이 제공자 (64511 -> 64510 내려옴)
		64522: {64599},        // 64521 은 제공자 아님
		64520: {64599},        // 64521 은 제공자 아님
		64504: {64599, 64501}, // 64501 이 제공자
	}}
	k.aspa[64561] = []uint32{0}     // AS0 = 제공자 없음 (Tier-1)
	k.aspa[64562] = []uint32{64561} // 64561 이 제공자
	k.aspa[64560] = []uint32{0}
	provs := map[uint32]bool{64510: true, 64520: true, 64540: true, 64550: true, 64560: true} // 우리 Transit = downstream
	cases := []struct {
		name, path string
		state      int
		down       bool
		bad        [4]uint32
	}{
		{"고객 경로", " 64501 64502", AspaValid, false, [4]uint32{}},
		{"prepend", " 64501 64501 64502 64502", AspaValid, false, [4]uint32{}},
		{"ASPA 없는 origin", " 64501 64505", AspaUnknown, false, [4]uint32{}},
		{"AS 하나", " 64501", AspaValid, false, [4]uint32{}},
		{"제공자 아님", " 64521 64522", AspaInvalid, false, [4]uint32{64522, 64521}},
		{"짧은 경로 ASPA 없음", " 64541 64542", AspaUnknown, false, [4]uint32{}},
		{"Tier-1 끼리 hop (upstream)", " 64563 64561 64562", AspaInvalid, false, [4]uint32{64561, 64563}},
		{"AS_SET", " 64520 {64530}", AspaInvalid, false, [4]uint32{}},
		// downstream (이웃 = Transit)
		{"올라갔다 내려옴", " 64510 64511 64512", AspaValid, true, [4]uint32{}},
		{"골짜기 = route leak", " 64520 64521 64522", AspaInvalid, true, [4]uint32{64522, 64521, 64520, 64521}},
		{"짧은 경로 ASPA 없음 (downstream)", " 64540 64541", AspaValid, true, [4]uint32{}},
		{"모두 ASPA 없음", " 64550 64551 64552", AspaUnknown, true, [4]uint32{}},
		{"Tier-1 끼리 hop (downstream)", " 64560 64561 64562", AspaValid, true, [4]uint32{}},
	}
	for _, c := range cases {
		r := k.ValidatePath(c.path, provs)
		if r.State != c.state || r.Down != c.down || [4]uint32{r.Bad1, r.Bad2, r.Bad3, r.Bad4} != c.bad {
			t.Errorf("%s : %+v (기대 %s)", c.name, r, aspaName[c.state])
		}
	}
	// 경로 중간이 제공자 아님 = Invalid
	k.aspa[64506] = []uint32{64599}
	if r := k.ValidatePath(" 64501 64506", nil); r.State != AspaInvalid || r.Bad1 != 64506 || r.Bad2 != 64501 {
		t.Errorf("Invalid : %+v", r)
	}
	if r := (&RPKI{}).ValidatePath(" 64501 64502", nil); r.State != AspaNone {
		t.Errorf("ASPA 표 없음 : %+v", r)
	}
	if r := k.ValidatePath("", nil); r.State != AspaNone {
		t.Errorf("경로 없음 : %+v", r)
	}
}

// 근거 글 -> 짧은 표시, 근거 순서 (REG, BGP, ROV, ASPA, IRR)
func TestASPAText(t *testing.T) {
	k := &RPKI{aspa: map[uint32][]uint32{64522: {64599, 64598}, 64502: {64501}, 64520: {64599}}}
	provs := map[uint32]bool{64520: true, 64550: true}
	for _, c := range []struct{ path, text, label string }{
		{" 64501 64502", "ASPA valid (upstream)", "ASPA Valid"},
		{" 64510 64511 64501 64502 64512", "ASPA unknown (upstream): no ASPA for AS64512, AS64501, AS64511", "ASPA Unknown"},
		{" 64550 64551", "ASPA valid (downstream)", "ASPA Valid"},
		{" 64550 64551 64552", "ASPA unknown (downstream): no ASPA for AS64552, AS64551, AS64550", "ASPA Unknown"},
		{" 64521 64522", "ASPA invalid (upstream): AS64522's ASPA does not list AS64521 (AS64522's ASPA: AS64599, AS64598)", "ASPA Invalid"},
		{" 64520 64521 64522", "ASPA invalid (downstream): AS64522's ASPA does not list AS64521 (AS64522's ASPA: AS64599, AS64598), AS64520's ASPA does not list AS64521 (AS64520's ASPA: AS64599) (route leak)", "ASPA Invalid"},
		{" 64520 {64530}", "ASPA invalid: AS_SET in AS_PATH", "ASPA Invalid"},
	} {
		text := k.aspaText(c.path, k.ValidatePath(c.path, provs))
		if text != c.text || reasonTag(text).Label != c.label {
			t.Errorf("%q : %q (기대 %q, %s)", c.path, text, c.text, c.label)
		}
	}
	// 너무 긴 경로 = 보지 않음, 제공자가 많으면 줄임
	long := strings.Repeat(" 1 2", aspaMaxPath)
	if s := k.aspaText(long, k.ValidatePath(long, nil)); s != "ASPA unknown: AS_PATH over 64 ASes (not checked)" {
		t.Error(s)
	}
	for i := range 25 {
		k.aspa[64530] = append(k.aspa[64530], uint32(65000+i))
	}
	if s := k.provText(64530); !strings.HasSuffix(s, "AS65019, ... (25 total)") {
		t.Error(s)
	}
	got := reasonOrder([]string{"IRR: no covering route object", "ASPA valid (upstream)", "ROV valid", "BGP history: x", "RPKI not-found: no covering VRP"})
	if strings.Join(got, ",") != "BGP history: x,ROV valid,RPKI not-found: no covering VRP,ASPA valid (upstream),IRR: no covering route object" {
		t.Errorf("순서 : %v", got)
	}
	if codeRank("bgp-known") >= codeRank("rpki-valid") || codeRank("rpki-valid") >= codeRank("aspa-valid") || codeRank("aspa-valid") >= codeRank("irr-none") {
		t.Error("codeRank 순서")
	}
}

// ASPA Invalid 경로 표 : update 로 모으기 / 바뀜 / del, 표 동작 (Set / 바뀜 / Del / peer down / router term / reset / 다시 판정 / 넘김), 화면 / API
func TestAspaInvalids(t *testing.T) {
	j := testJudge(t)
	j.bh, j.own, j.hist = NewBlackholes(), NewBlackholes(), NewHistory(1)
	j.rpki.aspa[64502] = []uint32{64599} // 64502 -> 64503 = Not Provider+ = Invalid
	j.rpki.aspa[64503] = []uint32{64599}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields), aspaInv: NewAspaInvalids(),
		routerNames: map[netip.Addr]string{}}
	path := " 64501 64503 64502"
	route := func(peer, origin, p string) {
		d.route(mkLine(map[int]string{7: peer, 10: "198.18.0.0", 11: "24", 16: origin, 14: p}))
	}
	// 수집 : update 가 ASPA Invalid 면 넣고, 같은 peer 가 Invalid 아닌 경로로 바꾸면 빼고, del 이면 뺌
	route("198.51.100.1", "64502", path)
	route("198.51.100.2", "64502", path)
	if d.aspaInv.Len() != 2 {
		t.Fatalf("update 로 모으기 : %d", d.aspaInv.Len())
	}
	route("198.51.100.1", "64510", " 64510") // ASPA 없는 origin = Unknown
	if d.aspaInv.Len() != 1 {
		t.Errorf("Invalid 아닌 경로로 바뀜 : %d", d.aspaInv.Len())
	}
	d.route(strings.Replace(mkLine(map[int]string{7: "198.51.100.2", 10: "198.18.0.0", 11: "24", 16: "64502", 14: path}), "add", "del", 1))
	if d.aspaInv.Len() != 0 {
		t.Errorf("del : %d", d.aspaInv.Len())
	}
	r1, r2, p1, p2 := mustAddr("192.0.2.1"), mustAddr("192.0.2.9"), mustAddr("198.51.100.1"), mustAddr("198.51.100.2")
	pfx := netip.MustParsePrefix("198.18.0.0/24")
	text := j.rpki.aspaText(path, j.rpki.ValidatePath(path, nil))
	set := func() {
		d.aspaInv.Set(r1, p1, pfx, 64502, path, text, time.Now())
		d.aspaInv.Set(r1, p2, pfx, 64502, path, text, time.Now())
		d.aspaInv.Set(r2, p1, pfx, 64502, path, text, time.Now())
	}
	set()
	rows := d.aspaInvNow()
	if len(rows) != 1 || rows[0].Peers != 3 || rows[0].Routers != 2 || rows[0].Path != "64501 64503 64502" || !strings.HasPrefix(rows[0].Text, "ASPA invalid (upstream): AS64502's ASPA does not list AS64503") {
		t.Errorf("묶음 : %+v", rows)
	}
	b := NewAspaInvalids()
	if n := b.Load(d.aspaInv.Save()); n != 3 || b.rows(nil)[0].Since != rows[0].Since {
		t.Errorf("넘김 : %d", n)
	}
	d.aspaInv.Del(r1, p1, pfx)
	d.aspaInv.PeerDown(r1, p2)
	d.aspaInv.PeerDown(r2, netip.Addr{})
	if d.aspaInv.Len() != 0 {
		t.Errorf("del / peer down / router term : %d", d.aspaInv.Len())
	}
	set()
	d.aspaInv.Reset()
	if d.aspaInv.Len() != 0 {
		t.Errorf("reset : %d", d.aspaInv.Len())
	}
	// ASPA 가 바뀌어 Invalid 가 아니게 됨 = 다시 판정으로 뺌
	set()
	j.rpki.aspa[64502], j.rpki.aspa[64503] = []uint32{64503}, []uint32{64501}
	if n := d.aspaInv.Recheck(j.rpki, nil); n != 3 || d.aspaInv.Len() != 0 {
		t.Errorf("다시 판정 : %d %d", n, d.aspaInv.Len())
	}
	j.rpki.aspa[64502], j.rpki.aspa[64503] = []uint32{64599}, []uint32{64599}
	set()
	h := d.apiHandler()
	for url, want := range map[string]string{
		"/aspa?v=all":        "198.18.0.0/24",
		"/aspa?v=4&as=64502": "AS64502 (origin)",
		"/api/aspa-invalid":  `"path": "64501 64503 64502"`,
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		h.ServeHTTP(w, r)
		if b, _ := io.ReadAll(w.Body); w.Code != 200 || !strings.Contains(string(b), want) {
			t.Errorf("%s : %d, %q 없음", url, w.Code, want)
		}
	}
}

// [aspa] providers : 적으면 그 번호만, 안 적으면 우리 AS 가 ASPA 에 등록한 제공자
func TestASPAProviders(t *testing.T) {
	load := func(conf string) *Config {
		f := filepath.Join(t.TempDir(), "c.conf")
		os.WriteFile(f, []byte(conf), 0o644)
		c, err := LoadConfig(f)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := load("[local]\nasn = 64500\n[aspa]\nproviders = 64510, 64511\n"); c.ASPAFromASPA || len(c.ASPAProviders) != 2 {
		t.Errorf("번호를 적음 : %+v", c)
	}
	if c := load("[local]\nasn = 64500\n"); !c.ASPAFromASPA || len(c.ASPAProviders) != 0 {
		t.Errorf("설정 없음 : %+v", c)
	}
	rpki := &RPKI{aspa: map[uint32][]uint32{64500: {64520, 64521}}}
	// 설정 없음 = 우리 AS 의 ASPA 제공자 (AS0 는 뺌), ASPA 가 바뀌면 다시
	j := &Judge{cfg: load("[local]\nasn = 64500\n"), rpki: rpki}
	if !j.setProviders() || j.provList() != "64520, 64521" {
		t.Errorf("ASPA 에서 : %s", j.provList())
	}
	if j.setProviders() {
		t.Error("그대로인데 바뀜")
	}
	rpki.aspa[64500] = []uint32{0}
	if !j.setProviders() || j.provList() != "" {
		t.Errorf("AS0 만 : %s", j.provList())
	}
	delete(rpki.aspa, 64500)
	if j.setProviders() || j.provList() != "" {
		t.Errorf("등록 없음 : %s", j.provList())
	}
	// 번호를 적음 = ASPA 는 안 봄
	j = &Judge{cfg: load("[local]\nasn = 64500\n[aspa]\nproviders = 64510\n"), rpki: &RPKI{aspa: map[uint32][]uint32{64500: {64520}}}}
	j.setProviders()
	if j.provList() != "64510" {
		t.Errorf("번호를 적음 : %s", j.provList())
	}
}
