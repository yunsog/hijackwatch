// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 이력 + 경로표 바이너리 : 번호 / 칸 / 가진 peer 수 / 빈 번호 / peer (map, 배열) 가 그대로
func TestStateBin(t *testing.T) {
	h := NewHistory(500000)
	h.Forget = 720
	c := NewCur(h)
	r1, p1 := mustAddr("192.0.2.1"), mustAddr("198.51.100.1")
	r2, p2 := mustAddr("192.0.2.2"), mustAddr("2001:db8::1")
	for i, s := range []string{"203.0.113.0/24", "198.51.100.0/23", "2001:db8::/32", "192.0.2.0/24"} {
		id, slot, ok := h.See(netip.MustParsePrefix(s), uint32(64500+i), 500001)
		if !ok {
			t.Fatal(s)
		}
		c.Add(r1, p1, id, slot)
		if i%2 == 0 {
			c.Add(r2, p2, id, slot)
		}
	}
	big := c.peer(mustAddr("192.0.2.3"), mustAddr("198.51.100.3"), true) // 배열 꼴 peer
	big.toDense()
	big.set(1, 1)
	c.Routes++
	h.Expire(0)
	h.free = append(h.free, 7) // 빈 번호도 그대로 가는지만 봄
	path := filepath.Join(t.TempDir(), "handover.bin")
	if err := writeStateBin(path, h, c); err != nil {
		t.Fatal(err)
	}
	h2, c2, err := readStateBin(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.ents, h2.ents) || !reflect.DeepEqual(h.free, h2.free) || !reflect.DeepEqual(h.ids, h2.ids) || h.Since != h2.Since || h.Forget != h2.Forget {
		t.Errorf("이력이 다름")
	}
	if h.nlen != h2.nlen { // 11-27 : 길이별 수 (Cover) 도 같아야 함
		t.Errorf("길이별 수가 다름")
	}
	// 옛 판 (1 = 처음 본 초 없음) 이 쓴 파일도 읽음 = 옛 판 -> 새 판 무중단 판 올리기
	path1 := filepath.Join(t.TempDir(), "handover1.bin")
	if err := writeStateBinMagic(path1, h, c, handoverMagic1); err != nil {
		t.Fatal(err)
	}
	h1, c1, err := readStateBin(path1)
	if err != nil || len(h1.ents) != len(h.ents) || h1.nlen != h.nlen || c1.Routes != c.Routes {
		t.Fatalf("옛 판 파일 : %v", err)
	}
	for i := range h.ents {
		for j := range h.ents[i].o {
			if o, o1 := h.ents[i].o[j], h1.ents[i].o[j]; o1.FirstAt != 0 || o1.Origin != o.Origin || o1.Hours != o.Hours {
				t.Fatalf("옛 판 칸 %d/%d : %+v / %+v", i, j, o1, o)
			}
		}
	}
	if c2.Routes != c.Routes || len(c2.peers) != len(c.peers) {
		t.Fatalf("경로표 %d/%d peer %d/%d", c2.Routes, c.Routes, len(c2.peers), len(c.peers))
	}
	for k, pr := range c.peers {
		pr2 := c2.peers[k]
		if pr2 == nil || pr2.n != pr.n || (pr.dense != nil) != (pr2.dense != nil) {
			t.Fatalf("peer %v", k)
		}
		pr.each(func(id uint32, v uint8) {
			if pr2.get(id) != v {
				t.Errorf("peer %v 번호 %d", k, id)
			}
		})
	}
	// 이어받은 경로표로 del : 이력의 Held 가 맞게 줄어듦
	c2.PeerDown(r1, p1)
	if c2.Routes != c.Routes-4 {
		t.Errorf("peer down 뒤 %d", c2.Routes)
	}
	// 잘린 파일
	if err := writeStateBin(path, h, c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readStateBin(path + "없음"); err == nil {
		t.Error("없는 파일")
	}
}

// 스트림 판 올리기 : 줄 경계에서 멈추고 (줄 일부는 넘김), 돌려받으면 이어 읽어 줄이 빠지거나 겹치지 않음
func TestFeedHandover(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvc := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvc <- c
	}()
	out := make(chan feedMsg, 64)
	stop := make(chan struct{})
	defer close(stop)
	ctl := newFeedCtl()
	go runFeed(ln.Addr().String(), "", out, stop, ctl, nil)
	srv := <-srvc
	defer srv.Close()
	if m := <-out; m.up == "" {
		t.Fatalf("%+v", m)
	}
	var got []string
	recv := func(n int) {
		for len(got) < n {
			select {
			case m := <-out:
				if m.hand != nil || m.err != nil {
					t.Fatalf("뜻밖의 %+v", m)
				}
				got = append(got, m.lines...)
			case <-time.After(5 * time.Second):
				t.Fatalf("줄 %d / %d", len(got), n)
			}
		}
	}
	srv.Write([]byte("a\nb\nc"))
	recv(2)
	ctl.pause <- struct{}{}
	var hand *feedHand
	for hand == nil {
		select {
		case m := <-out:
			got = append(got, m.lines...)
			hand = m.hand
		case <-time.After(5 * time.Second):
			t.Fatal("멈추지 않음")
		}
	}
	if hand.conn == nil || string(hand.rest) != "c" {
		t.Fatalf("넘긴 것 %+v %q", hand, hand.rest)
	}
	srv.Write([]byte("cc\nd\n")) // 멈춘 동안 온 줄 = 커널에 쌓임
	time.Sleep(100 * time.Millisecond)
	ctl.resume <- hand // 그만둠 = 돌려받아 이어 읽음 (새 판도 같은 방식으로 rest 부터 읽음)
	recv(4)
	if strings.Join(got, ",") != "a,b,ccc,d" {
		t.Errorf("줄 %q", got)
	}
	// 붙어 있지 않을 때 = 넘길 연결 없음
	if handoverArgs([]string{"x", "-c", "y", "-resume"})[3] != "-resume" || len(handoverArgs([]string{"x", "-resume"})) != 2 {
		t.Error("handoverArgs")
	}
}

// 넘겨받은 fd 확인 (11-27 버그) : HTTP = 듣기 소켓, 스트림 = 연결 소켓, 둘이 같거나 바뀌었거나 닫혔으면 -1
func TestInheritCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lf, _ := ln.(*net.TCPListener).File()
	cf, _ := c.(*net.TCPConn).File()
	defer lf.Close()
	defer cf.Close()
	l, s := int(lf.Fd()), int(cf.Fd())
	for _, x := range []struct{ http, feed, wantH, wantF int }{
		{l, s, l, s},     // 맞음
		{s, l, -1, -1},   // 바뀜
		{l, l, -1, -1},   // 같음
		{l, 9999, l, -1}, // 스트림 fd 닫힘
		{-1, s, -1, s},
	} {
		st := handoverState{HTTPFD: x.http, FeedFD: x.feed}
		inheritCheck(&st)
		if st.HTTPFD != x.wantH || st.FeedFD != x.wantF {
			t.Errorf("%d / %d -> %d / %d, 바람 %d / %d", x.http, x.feed, st.HTTPFD, st.FeedFD, x.wantH, x.wantF)
		}
	}
}
