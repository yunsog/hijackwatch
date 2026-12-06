// SPDX-License-Identifier: Apache-2.0

package main

// hist_test.go : 과거 BGP 이력 / 지금 경로표 (cur) / 과거 BGP 근거 시험

import (
	"compress/gzip"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistory(t *testing.T) {
	h := NewHistory(100)
	p := mustPrefix("203.0.113.0/24")
	h.See(p, 64501, 100)
	h.See(p, 64501, 105)
	h.See(p, 64502, 101)
	if o, seen, n, _ := h.Lookup(p, 64501, 0); !seen || n != 1 || o.First != 100 || o.Last != 105 || o.Hours != 2 {
		t.Errorf("Lookup : %+v %v %d", o, seen, n)
	}
	if _, seen, n, another := h.Lookup(p, 64509, 102); seen || n != 1 || another != 64501 {
		t.Errorf("since 102 : 64502 (101) 는 빠져야 : %v %d %d", seen, n, another)
	}
	for as := uint32(64503); as <= 64505; as++ { // 4 개 넘음 : 가장 오래 안 본 64502 를 바꿈
		h.See(p, as, 106)
	}
	if _, seen, _, _ := h.Lookup(p, 64502, 0); seen {
		t.Error("가득 찼을 때 가장 오래된 것을 안 바꿈")
	}
	h.See(mustPrefix("2001:db8::/32"), 64510, 50)
	if n := h.Expire(60); n != 1 || h.Len() != 1 {
		t.Errorf("Expire : %d 지움, prefix %d", n, h.Len())
	}
	if id, _, _ := h.See(mustPrefix("2001:db8::/48"), 64510, 107); id != 1 {
		t.Errorf("지운 번호를 다시 안 씀 : %d", id)
	}
	path := filepath.Join(t.TempDir(), "hist.tsv.gz")
	if err := h.Save(path); err != nil {
		t.Fatal(err)
	}
	h2, bad, err := LoadHistory(path, 999)
	if err != nil || bad != 0 || h2.Since != 100 || h2.Len() != 2 {
		t.Fatalf("읽기 : %v %d since %d len %d", err, bad, h2.Since, h2.Len())
	}
	if o, seen, n, _ := h2.Lookup(p, 64501, 0); !seen || n != 3 || o.Hours != 2 {
		t.Errorf("읽은 뒤 Lookup : %+v %v %d", o, seen, n)
	}
	if h3, _, err := LoadHistory(filepath.Join(t.TempDir(), "없음"), 7); err != nil || h3.Since != 7 {
		t.Errorf("파일 없으면 새로 : %v", err)
	}
}

// 시 셈 : 있으면 시 수 +1, forget (30 일 = 720 시) 넘게 빠지면 새로
func TestHistoryHours(t *testing.T) {
	h := NewHistory(100)
	p := mustPrefix("203.0.113.0/24")
	for d := uint32(100); d < 107; d++ {
		h.See(p, 64501, d)
		h.See(p, 64501, d) // 같은 시에 두 번 = 한 번
	}
	if o, _, _, _ := h.Lookup(p, 64501, 0); o.Hours != 7 || o.First != 100 {
		t.Errorf("7 일 : %+v", o)
	}
	h.See(p, 64501, 800) // 694 시 빠짐 (forget 720 안) = 이어서
	if o, _, _, _ := h.Lookup(p, 64501, 0); o.Hours != 8 || o.First != 100 {
		t.Errorf("30 일 안 : %+v", o)
	}
	h.See(p, 64501, 1521) // 721 시 빠짐 = 새로
	if o, _, _, _ := h.Lookup(p, 64501, 0); o.Hours != 1 || o.First != 1521 {
		t.Errorf("30 일 넘게 빠짐 : %+v", o)
	}
}

// 처음 판 (일 단위, 4 칸) 파일 : 날 -> 시, 있던 시 = 1 (새로 셈)
func TestHistoryLoadOld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hist.tsv.gz")
	f, _ := os.Create(path)
	z := gzip.NewWriter(f)
	z.Write([]byte("# since 20415\n198.51.100.0/24\t64502\t20415\t20416\n198.51.100.0/24\t64502\t20415\t20416\nx\t1\t2\t3\n"))
	z.Close()
	f.Close()
	h, bad, err := LoadHistory(path, 1)
	if err != nil || bad != 2 || h.Since != 20415*24 { // 같은 origin 두 번 + 틀린 줄
		t.Fatalf("읽기 : %v bad %d since %d", err, bad, h.Since)
	}
	if o, _, _, _ := h.Lookup(mustPrefix("198.51.100.0/24"), 64502, 0); o.Hours != 1 || o.First != 20416*24 || o.Last != 20416*24 {
		t.Errorf("처음 판 줄 : %+v", o)
	}
	if h.loadLine("198.51.100.0/24\t64503\t5\t6", 1) || !h.loadLine("198.51.100.0/24\t64503\t5\t6\t2", 1) {
		t.Error("시 단위는 5 칸")
	}
}

func held(h *History, p string, origin uint32) uint16 {
	o, _, _, _ := h.Lookup(mustPrefix(p), origin, 0)
	return o.Held
}

// 지금 경로표 : add / 바꿈 / del / peer down / 다시 연결, 날이 바뀌면 지금 있는 경로만 날 +1
func TestCur(t *testing.T) {
	h := NewHistory(100)
	c := NewCur(h)
	r1, r2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	pa, pb := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	add := func(router, peer netip.Addr, p string, origin uint32, day uint32) {
		id, slot, ok := h.See(mustPrefix(p), origin, day)
		if !ok {
			t.Fatal("See 실패")
		}
		c.Add(router, peer, id, slot)
	}
	add(r1, pa, "203.0.113.0/24", 64501, 100)
	add(r1, pa, "203.0.113.0/24", 64501, 100) // 같은 경로 다시 (속성만 바뀜)
	add(r1, pb, "203.0.113.0/24", 64501, 100)
	add(r2, pa, "203.0.113.0/24", 64501, 100)
	add(r1, pa, "198.51.100.0/24", 64502, 100)
	if n := held(h, "203.0.113.0/24", 64501); n != 3 || c.Routes != 4 {
		t.Errorf("add : held %d routes %d", n, c.Routes)
	}
	add(r1, pb, "203.0.113.0/24", 64666, 100) // 같은 peer 가 다른 origin 으로 바꿈
	if held(h, "203.0.113.0/24", 64501) != 2 || held(h, "203.0.113.0/24", 64666) != 1 || c.Routes != 4 {
		t.Error("바꿈")
	}
	for _, c2 := range []struct {
		p          string
		origin     uint32
		routers, n int
	}{{"203.0.113.0/24", 64501, 2, 2}, {"203.0.113.0/24", 64666, 1, 1}, {"203.0.113.0/24", 64999, 0, 0}, {"192.0.2.0/24", 64501, 0, 0}} {
		if r, n := c.Holders(mustPrefix(c2.p), c2.origin); r != c2.routers || n != c2.n {
			t.Errorf("Holders %s AS%d : 라우터 %d peer %d", c2.p, c2.origin, r, n)
		}
	}
	c.Del(r1, pb, mustPrefix("203.0.113.0/24"))
	c.Del(r1, pb, mustPrefix("203.0.113.0/24")) // 두 번 = 한 번
	if held(h, "203.0.113.0/24", 64666) != 0 || c.Routes != 3 {
		t.Error("del")
	}
	if n := c.PeerDown(r1, pa); n != 2 || held(h, "203.0.113.0/24", 64501) != 1 || held(h, "198.51.100.0/24", 64502) != 0 {
		t.Errorf("peer down : %d", n)
	}
	if m := h.MarkHeld(101); m != 1 { // 지금 있는 = r2 pa 의 64501 하나
		t.Errorf("MarkHeld : %d", m)
	}
	if o, _, _, _ := h.Lookup(mustPrefix("198.51.100.0/24"), 64502, 0); o.Hours != 1 {
		t.Errorf("없는 경로도 날을 셈 : %+v", o)
	}
	if o, _, _, _ := h.Lookup(mustPrefix("203.0.113.0/24"), 64501, 0); o.Hours != 2 || o.Last != 101 {
		t.Errorf("있는 경로 날 : %+v", o)
	}
	if n := h.Expire(200); n != 2 || h.Len() != 1 { // 64666 / 64502 는 지움, 지금 있는 64501 은 남김
		t.Errorf("Expire : 지운 %d, prefix %d", n, h.Len())
	}
	c.RouterDown(r2)
	if held(h, "203.0.113.0/24", 64501) != 0 || c.Routes != 0 || c.Peers() != 1 { // r1 pb = 경로 없이 up
		t.Error("router down")
	}
	add(r1, pa, "203.0.113.0/24", 64501, 102)
	c.Reset()
	if held(h, "203.0.113.0/24", 64501) != 0 || c.Routes != 0 {
		t.Error("Reset")
	}
}

// 가진 peer 가 있는 칸은 바꾸지 않음 (cur 가 가리킴)
func TestHistoryHeldSlot(t *testing.T) {
	h := NewHistory(100)
	c := NewCur(h)
	p := "203.0.113.0/24"
	r := netip.MustParseAddr("192.0.2.1")
	for i := range histMaxOrigins {
		id, slot, _ := h.See(mustPrefix(p), uint32(64501+i), 100)
		c.Add(r, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), id, slot)
	}
	if _, _, ok := h.See(mustPrefix(p), 64600, 101); ok {
		t.Error("모두 지금 있는데 칸을 바꿈")
	}
}

// 많은 경로 = 배열로 옮김
func TestPeerRIBDense(t *testing.T) {
	pr := &peerRIB{small: map[uint32]uint8{}}
	for id := uint32(0); id <= denseAt; id++ {
		pr.set(id*2, 1)
	}
	if pr.dense == nil || pr.n != denseAt+1 || pr.get(4) != 1 || pr.get(5) != 0 {
		t.Fatalf("배열 : %v %d", pr.dense == nil, pr.n)
	}
	pr.set(4, 0)
	pr.set(10_000_000, 2)
	n := 0
	pr.each(func(uint32, uint8) { n++ })
	if pr.n != denseAt+1 || n != pr.n || pr.get(10_000_000) != 2 {
		t.Errorf("배열 고치기 : %d %d", pr.n, n)
	}
}

func TestJudgeHist(t *testing.T) {
	j := testJudge(t)
	j.cfg.HistDays, j.cfg.KnownHours = 30, 6
	now := hourOf(time.Now())
	j.hist = NewHistory(now - 2) // 2 시간만 쌓임 (known 6 시간 미만) = 아직 "새 origin" 안 씀
	p := mustPrefix("100.64.1.0/24")
	j.hist.See(p, 64520, now-1)
	buf := make([]string, 0, maxFields)
	check := func() Verdict {
		r, _ := ParseRoute(mkLine(map[int]string{10: "100.64.1.0", 16: "64509", 14: " 64509"}), buf) // RPKI not-found
		return j.Check(&r)
	}
	if v := check(); v.Score != 0 {
		t.Errorf("이력 2 시간인데 점수 : %+v", v)
	}
	j.hist.Since = now - 5*24 // 11-26 : known 만큼 쌓이면 켬 (전에는 hist_days 30 일)
	if v := j.check(&Route{Add: true, Prefix: p, Origin: 64509, OriginOK: true}, true); v.Score != scoreNewOrigin ||
		!strings.Contains(bgpReason(v).Text, "other origins in the last 5 days: 100.64.1.0/24 AS64520. AS64509 is new") {
		t.Errorf("이력 5 일 새 origin : %+v", v.Reasons)
	}
	j.hist.Since = now - 40*24
	if v := check(); v.Score != scoreNewOrigin || lastCode(v) != "new-origin" { // 앞은 rpki-notfound (점수 0)
		t.Errorf("새 origin : %+v", v)
	}
	// 11-26 : 판정한 뒤 이력에 넣으므로 다음 줄 (두 번째 peer, 다시 판정) 에는 자기 자신이 "본 origin" = 그래도 새 origin (전에는 0 점)
	j.hist.See(p, 64509, now)
	if v := check(); v.Score != scoreNewOrigin || v.Known || scoreNewOrigin != 200 {
		t.Errorf("본 origin (1 시간) + 다른 origin 있음 : %+v", v)
	}
	if v := j.check(&Route{Add: true, Prefix: p, Origin: 64509, OriginOK: true}, true); lastCode(v) != "new-origin" ||
		!strings.Contains(bgpReason(v).Text, "AS64509 is a new origin (") {
		t.Errorf("짧게 본 새 origin 근거 : %+v", v.Reasons)
	}
	id, _ := j.hist.find(p)
	for i := range j.hist.ents[id].o { // 다른 origin 64520 이 31 일 전이 마지막 = 지난 30 일 없음 -> 짧게 본 경로 = BGP Unknown
		if o := &j.hist.ents[id].o[i]; o.Origin == 64520 {
			o.First, o.Last = now-40*24, now-31*24
		}
	}
	if v := j.check(&Route{Add: true, Prefix: p, Origin: 64509, OriginOK: true}, true); v.Score != scoreUnknown || lastCode(v) != "bgp-unknown" {
		t.Errorf("다른 origin 없이 짧게 본 경로 : %+v", v.Reasons)
	}
	for i := range j.hist.ents[id].o { // 64520 다시 지난 30 일 안
		if o := &j.hist.ents[id].o[i]; o.Origin == 64520 {
			o.Last = now - 1
		}
	}
	for i := range j.hist.ents[id].o { // 6 시간 있었음
		if o := &j.hist.ents[id].o[i]; o.Origin == 64509 {
			*o = histOrigin{Origin: 64509, First: now - 6, Last: now - 1, Hours: 6}
		}
	}
	if v := check(); !v.Known || v.Score != scoreKnown || v.Reasons != nil { // 의심 아님 = 근거 글 없음
		t.Errorf("오래 있던 경로 : %+v", v)
	}
	if v := j.check(&Route{Add: true, Prefix: p, Origin: 64509, OriginOK: true}, true); lastCode(v) != "bgp-known" {
		t.Errorf("오래 있던 경로 근거 : %+v", v.Reasons)
	}
	for i := range j.hist.ents[id].o { // 31 일 전이 마지막 = 잊음 -> 오래 있던 경로 아님, 다른 origin 이 있으니 새 origin
		if o := &j.hist.ents[id].o[i]; o.Origin == 64509 {
			o.Last = now - 31*24
		}
	}
	if v := check(); v.Known || v.Score != scoreNewOrigin {
		t.Errorf("30 일 넘게 빠진 경로 : %+v", v)
	}
	j.cfg.KnownHours = 0
	if v := check(); v.Known {
		t.Error("known = 0 인데 씀")
	}
}

func TestParseHours(t *testing.T) {
	for in, want := range map[string]int{"6h": 6, "7d": 168, "0": 0, "30d": 720} {
		if n, err := parseHours(in); err != nil || n != want {
			t.Errorf("%s : %d %v", in, n, err)
		}
	}
	for _, in := range []string{"90m", "-1h", "400d", "x"} {
		if _, err := parseHours(in); err == nil {
			t.Errorf("%s 를 받음", in)
		}
	}
}

// lastCode : 마지막 근거의 code (없으면 "")
// lastCode : 과거 BGP 근거의 code (11-27 : 근거는 중요도 순 = REG, BGP, RPKI, IRR)
func lastCode(v Verdict) string { return bgpReason(v).Code }

// bgpReason : 과거 BGP 근거 (없으면 빈 값)
func bgpReason(v Verdict) Reason {
	for _, x := range v.Reasons {
		if codeRank(x.Code) == 1 {
			return x
		}
	}
	return Reason{}
}
