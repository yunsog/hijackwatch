// SPDX-License-Identifier: Apache-2.0

package main

// event_test.go : 의심 건 열기 / 닫기 / 저장 시험

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestEvents(t *testing.T) {
	j := testJudge(t)
	buf := make([]string, 0, maxFields)
	es := NewEvents()
	var opened, closed []string
	es.OnOpen = func(e *Event) { opened = append(opened, e.Prefix.String()) }
	es.OnClose = func(e *Event) { closed = append(closed, e.EndWhy) }
	feed := func(set map[int]string) {
		r, err := ParseRoute(mkLine(set), buf)
		if err != nil {
			t.Fatal(err)
		}
		v := j.Check(&r)
		if r.Add {
			es.Route(&r, &v)
		} else {
			es.Withdraw(&r)
		}
	}
	bad := map[int]string{16: "64509", 14: " 64502 64509"} // 감시 대역 203.0.113.0/24 탈취
	feed(bad)
	feed(bad) // 같은 건 다시 = 고침만
	if es.Len() != 1 || len(opened) != 1 {
		t.Fatalf("열기 : %d %v", es.Len(), opened)
	}
	feed(map[int]string{16: "64501", 14: " 64501"}) // 같은 peer 에서 정상 경로 = 닫음
	feed(bad)
	feed(map[int]string{0: "del", 14: "", 15: "", 16: ""}) // 철회
	feed(bad)
	feed(map[int]string{16: "64510", 14: " 64510"})              // 다른 origin 의 의심 = 닫고 새로
	feed(map[int]string{21: "65535:666"})                        // 블랙홀
	want := []string{"recv:64501", "del", "origin", "blackhole"} // 11-27 : 의심 아닌 경로 = recv:<origin>
	if len(closed) != len(want) || len(opened) != 4 || es.Len() != 0 {
		t.Fatalf("닫기 : %v, 엶 %d, 남음 %d", closed, len(opened), es.Len())
	}
	for i := range want {
		if closed[i] != want[i] {
			t.Errorf("닫은 까닭 %d : %s, 기대 %s", i, closed[i], want[i])
		}
	}

	// 다른 peer / router 로 열고 peer down / router term
	feed(bad)
	feed(map[int]string{16: "64509", 14: " 64502 64509", 7: "198.51.100.2"})
	feed(map[int]string{16: "64509", 14: " 64502 64509", 4: "192.0.2.2"})
	if n := es.PeerDown(mustAddr("192.0.2.1"), mustAddr("198.51.100.2"), "t"); n != 1 || es.Len() != 2 {
		t.Errorf("peer down : %d, 남음 %d", n, es.Len())
	}
	if n := es.RouterDown(mustAddr("192.0.2.1"), "t"); n != 1 || es.Len() != 1 {
		t.Errorf("router term : %d, 남음 %d", n, es.Len())
	}

	// 저장 -> 읽기 -> 스냅숏 (다시 나온 것만 남음)
	feed(bad)
	path := filepath.Join(t.TempDir(), "events.json")
	if err := es.Save(path); err != nil {
		t.Fatal(err)
	}
	es2, badLines, err := LoadEvents(path)
	if err != nil || badLines != 0 || es2.Len() != 2 || es2.nextID != es.nextID {
		t.Fatalf("읽기 : %v, 틀린 줄 %d, %d 건, next %d / %d", err, badLines, es2.Len(), es2.nextID, es.nextID)
	}
	es = es2
	es.MarkAll()
	feed(bad) // 192.0.2.1 의 건만 다시 나옴
	if n := es.SweepUnseen("t"); n != 1 || es.Len() != 1 {
		t.Errorf("스냅숏 정리 : 닫음 %d, 남음 %d", n, es.Len())
	}
	if e := es.Open()[0]; e.Router.String() != "192.0.2.1" || !e.Watch || e.First == "" {
		t.Errorf("남은 건 : %+v", e)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestEventsMinLevel(t *testing.T) {
	es := NewEvents()
	es.MinLevel = rankMid
	r, _ := ParseRoute(mkLine(nil), make([]string, 0, maxFields))
	es.Route(&r, &Verdict{Kind: JudgeDone, Score: 25}) // low : 감시 대역 밖이면 열지 않음
	if es.Len() != 0 {
		t.Fatal("low 를 엶")
	}
	es.Route(&r, &Verdict{Kind: JudgeDone, Score: 25, Watch: &WatchEntry{AS: 1}}) // 감시 대역은 문턱 없이
	if es.Len() != 1 {
		t.Fatal("감시 대역 low 를 안 엶")
	}
	es.Route(&r, &Verdict{Kind: JudgeDone, Score: 25}) // 같은 열쇠가 low (감시 밖) 로 = 닫음
	if es.Len() != 0 {
		t.Fatal("문턱 아래로 바뀐 건을 안 닫음")
	}
}

// 발생 번호 (11-27 사용자) : 같은 (prefix, origin) 의 열린 건이 있으면 같은 번호, 모두 닫힌 뒤 다시 열면 새 번호
func TestEpisodes(t *testing.T) {
	es := NewEvents()
	es.MinLevel = rankMid
	p := mustPrefix("198.51.100.0/24")
	r1 := netip.MustParseAddr("192.0.2.1")
	r2 := netip.MustParseAddr("192.0.2.2")
	v := Verdict{Kind: JudgeDone, Score: 200}
	open := func(router netip.Addr) *Event {
		r := Route{Add: true, Prefix: p, Router: router, PeerIP: router, Origin: 64509, Time: "2026-11-27 00:00:00.000000"}
		es.Route(&r, &v)
		return es.Get(evKey{p, router, router})
	}
	a := open(r1)
	b := open(r2) // 첫 건이 열려 있음 = 같은 발생
	if a.Episode != a.ID || b.Episode != a.ID {
		t.Fatalf("같은 발생 : %d %d (첫 건 %d)", a.Episode, b.Episode, a.ID)
	}
	es.Withdraw(&Route{Prefix: p, Router: r1, PeerIP: r1})
	c := open(r1) // b 가 아직 열림 = 같은 발생
	es.Withdraw(&Route{Prefix: p, Router: r1, PeerIP: r1})
	es.Withdraw(&Route{Prefix: p, Router: r2, PeerIP: r2})
	d := open(r1) // 모두 닫힌 뒤 = 새 발생
	if c.Episode != a.ID || d.Episode != d.ID || d.Episode == a.ID || len(es.eps) != 1 {
		t.Errorf("다시 발생 : c %d, d %d (d.ID %d), eps %d", c.Episode, d.Episode, d.ID, len(es.eps))
	}
}
