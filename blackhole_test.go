// SPDX-License-Identifier: Apache-2.0

package main

// blackhole_test.go : 블랙홀 경로 표, *:N 설정, 다른 peer 의 블랙홀로 닫기 시험 (값은 문서용 AS / 주소)

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBlackholes(t *testing.T) {
	r, p1, p2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	x := netip.MustParsePrefix("203.0.113.1/32")
	b := NewBlackholes()
	if !b.Add(r, p1, x, 64509) || b.Add(r, p2, x, 64509) || !b.Has(x, 64509) || b.Has(x, 64510) {
		t.Fatal("넣기 / 찾기")
	}
	b.Del(r, p1, x)
	if !b.Has(x, 64509) {
		t.Error("한 peer 가 남음")
	}
	if !b.Add(r, p2, x, 64510) || b.Has(x, 64509) { // 같은 peer 가 다른 origin 으로 바꿈
		t.Error("origin 바뀜")
	}
	b.Add(r, p1, x, 64510)
	b2 := NewBlackholes()
	if b2.Load(b.Save()) != 2 || !b2.Has(x, 64510) {
		t.Error("넘기기")
	}
	b.PeerDown(r, p1)
	if n, k := b.Len(); n != 1 || k != 1 {
		t.Errorf("peer down : %d %d", n, k)
	}
	b.PeerDown(r, netip.Addr{})
	if n, _ := b.Len(); n != 0 || b.Has(x, 64510) {
		t.Error("router down")
	}
	var nb *Blackholes
	if nb.Has(x, 64510) {
		t.Error("nil")
	}
}

// bhJudge : blackhole 설정만 바꾼 판정기
func bhJudge(t *testing.T, val string) (*Judge, error) {
	dir := t.TempDir()
	wf := filepath.Join(dir, "watch.tsv")
	os.WriteFile(wf, []byte("reg\t203.0.113.0/24\t64501\t1\t우리\n"), 0o644)
	cf := filepath.Join(dir, "c.conf")
	os.WriteFile(cf, []byte("[local]\nasn = 64500\nblackhole = "+val+"\n[watch]\nfile = "+wf+"\n"), 0o644)
	cfg, err := LoadConfig(cf)
	if err != nil {
		return nil, err
	}
	w, err := LoadWatch(wf)
	if err != nil {
		t.Fatal(err)
	}
	return &Judge{cfg: cfg, watch: w, rpki: testRPKI(t)}, nil
}

func TestBlackholeAny(t *testing.T) {
	for _, bad := range []string{"*:x", "*:70000", "*:"} {
		if _, err := bhJudge(t, bad); err == nil {
			t.Errorf("%q 를 받음", bad)
		}
	}
	j, err := bhJudge(t, "65535:666, *:666")
	if err != nil {
		t.Fatal(err)
	}
	for comms, want := range map[string]bool{"65535:666": true, "64500:1 13537:666": true, "13537:6660": false, "666:1": false, "": false} {
		if got := j.isBlackhole(comms); got != want {
			t.Errorf("%q : %v", comms, got)
		}
	}
}

// 다른 peer 가 같은 (prefix, origin) 을 블랙홀로 가짐 = community 없는 경로도 블랙홀 (먼저 열린 건도 닫음)
func TestDaemonBlackholePeer(t *testing.T) {
	j := testJudge(t)
	j.bh, j.hist = NewBlackholes(), NewHistory(1)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields)}
	route := func(set map[int]string) {
		set[10], set[11], set[16], set[14] = "203.0.113.5", "32", "64509", " 64502 64509" // 감시 대역 + RPKI invalid
		d.route(mkLine(set))
	}
	route(map[int]string{7: "198.51.100.1"}) // community 없음 = 열림
	if d.es.Len() != 1 {
		t.Fatalf("열린 건 %d", d.es.Len())
	}
	route(map[int]string{7: "198.51.100.2", 21: "65535:666"}) // 다른 peer 의 블랙홀 = 앞 건 닫음
	if d.es.Len() != 0 || d.st.BlackholeShut != 1 {
		t.Fatalf("블랙홀 뒤 열린 %d, 닫음 %d", d.es.Len(), d.st.BlackholeShut)
	}
	route(map[int]string{7: "198.51.100.1"}) // 같은 경로 다시 (update) = 블랙홀로 봄
	if d.es.Len() != 0 {
		t.Fatal("블랙홀이 있는 동안 다시 열림")
	}
	d.route(mkLine(map[int]string{0: "del", 7: "198.51.100.2", 10: "203.0.113.5", 11: "32", 16: "64509"})) // 블랙홀 철회
	route(map[int]string{7: "198.51.100.1"})
	if d.es.Len() != 1 {
		t.Fatal("블랙홀이 없어진 뒤 다시 열려야 함")
	}
}

// 다른 peer 에 감시 대역 주인 (AS64501) 을 거친 같은 (prefix, origin) 경로 = 주인 없는 경로 건도 닫고 열지 않음 (11-28)
func TestDaemonOwnerPath(t *testing.T) {
	j := testJudge(t)
	j.own, j.hist = NewBlackholes(), NewHistory(1)
	j.cfg.EventLevel = rankHigh // 운영과 같이 (감시 대역 밖 RPKI invalid = mid 는 건 안 엶)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields)}
	d.es.MinLevel = rankHigh
	route := func(peer, path string) {
		d.route(mkLine(map[int]string{7: peer, 10: "203.0.113.5", 11: "32", 16: "64509", 14: path}))
	}
	del := func(peer string) {
		d.route(mkLine(map[int]string{0: "del", 7: peer, 10: "203.0.113.5", 11: "32", 16: "64509"}))
	}
	var why []string
	d.es.OnClose = func(e *Event) { why = append(why, e.Peer.String()+" "+e.EndWhy) }
	route("198.51.100.1", " 64502 64509") // 주인 없음 = 열림
	if d.es.Len() != 1 {
		t.Fatalf("열린 건 %d", d.es.Len())
	}
	route("198.51.100.2", " 64502 64501 64509") // 다른 peer 에 주인 경유 = 앞 건 닫음
	if d.es.Len() != 0 || d.st.OwnerShut != 1 || len(why) != 1 || why[0] != "198.51.100.1 owner:64501" {
		t.Fatalf("주인 경유 뒤 열린 %d, 닫음 %d %v", d.es.Len(), d.st.OwnerShut, why)
	}
	route("198.51.100.3", " 64503 64509")       // 있는 동안 주인 없는 경로 = 안 열림
	route("198.51.100.2", " 64502 64501 64509") // 같은 경로 다시 = 더 닫을 것 없음
	if d.es.Len() != 0 || d.st.OwnerShut != 1 {
		t.Fatalf("주인 경유가 있는 동안 열린 %d, 닫음 %d", d.es.Len(), d.st.OwnerShut)
	}
	v := j.check(&Route{Add: true, Prefix: netip.MustParsePrefix("203.0.113.5/32"), Origin: 64509, Path: " 64503 64509", PathLen: 2}, true)
	if v.Watch != nil || !v.OwnerPath || len(v.Reasons) == 0 || reasonTag(v.Reasons[0].Text).Label != "REG Owner Path" {
		t.Fatalf("근거 %+v", v.Reasons)
	}
	route("198.51.100.2", " 64502 64509") // 주인 경유 peer 가 주인 없는 경로로 바뀜 = 자기 옛 경로는 빼고 봄 = 열림
	if d.es.Len() != 1 {
		t.Fatalf("주인 경유가 없어진 peer 열린 %d", d.es.Len())
	}
	del("198.51.100.2")
	route("198.51.100.4", " 64502 64501 64509")
	del("198.51.100.4") // 주인 경유 모두 철회
	if n, _ := j.own.Len(); n != 0 || d.es.Len() != 0 {
		t.Fatalf("철회 뒤 표 %d, 열린 %d", n, d.es.Len())
	}
	route("198.51.100.3", " 64503 64509") // 그 뒤 update = 다시 열림
	if d.es.Len() != 1 {
		t.Fatal("주인 경유가 없어진 뒤 다시 열려야 함")
	}
}

// 이전 origin 사라짐 (11-28 사용자, 예 198.18.162.0/24 AS64510 -> AS64511) : RPKI Notfound + IRR None 이고 덮는 이력의 다른 origin 을
// 지금 가진 peer 가 없으면 New Origin 아님 (Unknown). 다른 origin 이 나중에 사라지면 열린 건을 다음 분에 다시 판정해 닫음
func TestDaemonOwnerGone(t *testing.T) {
	j := testJudge(t)
	j.bh, j.own, j.hist, j.live, j.held = NewBlackholes(), NewBlackholes(), NewHistory(1), true, true
	j.cfg.EventLevel = rankHigh
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields), hour: hourOf(time.Now())}
	d.es.MinLevel = rankHigh
	var why []string
	d.es.OnClose = func(e *Event) { why = append(why, e.Peer.String()+" "+e.EndWhy) }
	route := func(peer, pfx, origin string) {
		d.route(mkLine(map[int]string{7: peer, 10: pfx, 11: "24", 16: origin, 14: " 64502 " + origin}))
	}
	del := func(peer, pfx string) {
		d.route(mkLine(map[int]string{0: "del", 7: peer, 10: pfx, 11: "24", 16: "64510"}))
	}
	route("198.51.100.1", "198.18.162.0", "64510") // 옛 주인 (처음 = Unknown, 건 없음)
	route("198.51.100.2", "198.18.162.0", "64511") // 옛 주인이 있는 동안 새 origin = New Origin 하이제킹
	if d.es.Len() != 1 {
		t.Fatalf("새 origin 열린 건 %d", d.es.Len())
	}
	d.rejudgeGone() // 사라진 것 없음 = 그대로
	if d.es.Len() != 1 {
		t.Fatal("옛 주인이 있는데 닫힘")
	}
	del("198.51.100.1", "198.18.162.0") // 옛 주인 철회 -> 다음 분에 다시 판정 = 닫음
	d.rejudgeGone()
	if d.es.Len() != 0 || len(why) != 1 || why[0] != "198.51.100.2 owner-gone" {
		t.Fatalf("옛 주인 사라진 뒤 열린 %d, 닫음 %v", d.es.Len(), why)
	}
	route("198.51.100.3", "198.18.162.0", "64511") // 그 뒤 update = Unknown (근거 글 = 모두 지금 없음)
	if d.es.Len() != 0 {
		t.Fatal("옛 주인이 없는데 열림")
	}
	r := &Route{Add: true, Prefix: netip.MustParsePrefix("198.18.162.0/24"), Origin: 64511, Path: " 64502 64511", PathLen: 2}
	v := j.check(r, true)
	if v.NewOrigin || v.Hijack || len(v.Reasons) == 0 || reasonTag(v.Reasons[0].Text).Label != "BGP Unknown" || !strings.Contains(v.Reasons[0].Text, "All gone now") {
		t.Fatalf("근거 %+v", v.Reasons)
	}
	if j.held = false; !j.check(r, false).NewOrigin { // 스냅숏 중 (Held 가 덜 셈) = 예외 안 봄
		t.Error("스냅숏 중에도 예외")
	}
	j.held = true
	route("198.51.100.1", "198.51.100.0", "64510") // RPKI 가 있는 prefix (198.51.100.0/22 AS64502 = 이 origin 은 Invalid) 는 예외 아님
	del("198.51.100.1", "198.51.100.0")
	if v := j.check(&Route{Add: true, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Origin: 64511, Path: " 64502 64511", PathLen: 2}, false); !v.NewOrigin {
		t.Errorf("RPKI Invalid 인데 예외 : %+v", v)
	}
}

// known 지남 (11-29 사용자) : 판정 때 known 미만 (New Origin) 이던 건은 update 없이 known 을 넘으면 시마다 다시 판정해 닫음
func TestDaemonRejudgeKnown(t *testing.T) {
	j := testJudge(t)
	j.bh, j.own, j.hist, j.live, j.held = NewBlackholes(), NewBlackholes(), NewHistory(1), true, true
	j.cfg.EventLevel = rankHigh
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields), hour: hourOf(time.Now())}
	d.es.MinLevel = rankHigh
	var why []string
	d.es.OnClose = func(e *Event) { why = append(why, e.Peer.String()+" "+e.EndWhy) }
	route := func(peer, origin string) {
		d.route(mkLine(map[int]string{7: peer, 10: "198.18.162.0", 11: "24", 16: origin, 14: " 64502 " + origin}))
	}
	route("198.51.100.1", "64510") // 옛 주인
	route("198.51.100.2", "64511") // 새 origin = New Origin 하이제킹
	route("198.51.100.3", "64511")
	if d.es.Len() != 2 {
		t.Fatalf("새 origin 열린 건 %d", d.es.Len())
	}
	d.rejudgeKnown() // 아직 known 미만 = 그대로
	if d.es.Len() != 2 {
		t.Fatal("known 미만인데 닫힘")
	}
	for i := range j.hist.ents { // update 없이 known 시간이 지남 (시마다 MarkHeld 로 늘어난 것)
		for k := range j.hist.ents[i].o {
			if o := &j.hist.ents[i].o[k]; o.Origin == 64511 {
				o.Hours = uint16(j.cfg.KnownHours)
			}
		}
	}
	route("198.51.100.3", "64511") // update 가 와도 닫힌 이유 known (국제 Whitelist 이력)
	d.rejudgeKnown()
	if d.es.Len() != 0 || len(why) != 2 || why[0] != "198.51.100.3 known" || why[1] != "198.51.100.2 known" {
		t.Fatalf("known 지난 뒤 열린 %d, 닫음 %v", d.es.Len(), why)
	}
}

// ROA 생성 (12-01 사용자) : New Origin 하이제킹 (RPKI Notfound) 뒤 그 origin 의 ROA 가 생기면 의심 아님 = 닫힌 이유 roa.
// 시마다 다시 판정 (rejudgeKnown) 과 update 둘 다. 전 = 시마다 다시 판정에서 known 이 아니어도 "known" 으로 닫혔음
func TestDaemonROANew(t *testing.T) {
	j := testJudge(t)
	j.bh, j.own, j.hist, j.live, j.held = NewBlackholes(), NewBlackholes(), NewHistory(1), true, true
	j.cfg.EventLevel = rankHigh
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), cur: NewCur(j.hist), buf: make([]string, 0, maxFields), hour: hourOf(time.Now())}
	d.es.MinLevel = rankHigh
	var why []string
	d.es.OnClose = func(e *Event) { why = append(why, e.Peer.String()+" "+e.EndWhy) }
	route := func(peer, origin string) {
		d.route(mkLine(map[int]string{7: peer, 10: "198.18.162.0", 11: "24", 16: origin, 14: " 64502 " + origin}))
	}
	route("198.51.100.1", "64510") // 옛 주인
	route("198.51.100.2", "64511") // New Origin 하이제킹 (두 peer)
	route("198.51.100.3", "64511")
	if d.es.Len() != 2 {
		t.Fatalf("새 origin 열린 건 %d", d.es.Len())
	}
	d.rejudgeKnown() // ROA 없음 = 그대로
	if d.es.Len() != 2 {
		t.Fatal("ROA 가 없는데 닫힘")
	}
	k, err := LoadJSONDelta(strings.NewReader(`{"reset":true,"session":"1","serial":3,"announced":[
{"type":"routeOrigin","asn":"AS64511","prefix":"198.18.162.0/24","maxLength":24}],"withdrawn":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	j.rpki = k
	route("198.51.100.3", "64511") // update = 의심 아님, ROA 생성
	d.rejudgeKnown()               // 시마다 다시 판정 = ROA 생성 (known 아님)
	slices.Sort(why)
	if d.es.Len() != 0 || !slices.Equal(why, []string{"198.51.100.2 roa", "198.51.100.3 roa"}) {
		t.Fatalf("ROA 생긴 뒤 열린 %d, 닫음 %v", d.es.Len(), why)
	}
}
