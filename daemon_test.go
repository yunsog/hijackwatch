// SPDX-License-Identifier: Apache-2.0

package main

// daemon_test.go : 상주 모드 시험 = 가짜 해태 (json-delta) + 가짜 봉수대 (줄 스트림, kafka.md 9 장 순서)

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// streamRoute : 줄 스트림의 unicast_prefix 줄
func streamRoute(set map[int]string) string { return "openbmp.parsed.unicast_prefix\t" + mkLine(set) }

// streamPeer / streamRouter : peer up/down, router init/term 줄
func streamPeer(action, router, peer string) string {
	f := make([]string, 31)
	f[0], f[6], f[7], f[8], f[9] = action, router, "2026-11-23 12:00:00.000000", "64501", peer
	return "openbmp.parsed.peer\t" + strings.Join(f, "\t")
}

func streamRouter(action, router string) string {
	f := make([]string, 12)
	f[0], f[2], f[4], f[10] = action, "R1", router, "2026-11-23 12:00:00.000000"
	return "openbmp.parsed.router\t" + strings.Join(f, "\t")
}

// fakeStream : 연결마다 sessions[i] 의 줄을 보내고 닫음 (마지막 것은 닫지 않고 둠). 받은 views 줄을 viewsCh 로
func fakeStream(t *testing.T, sessions [][]string, viewsCh chan<- string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			v, _ := bufio.NewReader(c).ReadString('\n')
			viewsCh <- strings.TrimSpace(v)
			fmt.Fprintf(c, "stream\thello\t0.5.0\t%s\n", strings.TrimSpace(v))
			for _, l := range sessions[min(i, len(sessions)-1)] {
				fmt.Fprintln(c, l)
			}
			if i < len(sessions)-1 {
				c.Close()
			} else {
				defer c.Close()
			}
		}
	}()
	return ln.Addr().String()
}

func TestDaemonStream(t *testing.T) {
	dir := t.TempDir()
	rpki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"reset":true,"session":"1","serial":2,"announced":[{"type":"routeOrigin","asn":"AS64501","prefix":"203.0.113.0/24","maxLength":24}]}`)
	}))
	defer rpki.Close()
	wf := filepath.Join(dir, "watch.tsv")
	os.WriteFile(wf, []byte("reg\t203.0.113.0/24\t64501\t1\t우리\n"), 0o644)

	hijack := streamRoute(map[int]string{16: "64509", 14: " 64502 64509"})                     // 감시 대역 + RPKI invalid
	hijack2 := streamRoute(map[int]string{16: "64509", 14: " 64502 64509", 7: "198.51.100.2"}) // 다른 peer
	snapEnd := "stream\tsnapshot_end\t5"
	s1 := []string{streamRouter("init", "192.0.2.1"), streamPeer("up", "192.0.2.1", "198.51.100.1"), hijack, hijack2, snapEnd,
		streamRoute(map[int]string{0: "del", 14: "", 15: "", 16: "64509", 7: "198.51.100.2"}), // 실시간 철회 (origin 채워짐)
		"stream\tkeepalive\t2026-11-23 12:00:30", "이상한 줄"}
	s2 := []string{streamRouter("init", "192.0.2.1"), snapEnd} // 다시 붙음 : 스냅숏에 그 경로가 없음
	views := make(chan string, 4)
	addr := fakeStream(t, [][]string{s1, s2}, views)

	cfg := &Config{IBGPRouters: map[netip.Addr]bool{}, Blackhole: map[string]bool{}, WatchFile: wf, RPKIURL: rpki.URL,
		FeedAddr: addr, FeedViews: "in-pre,loc-rib", StateDir: dir, RPKIInterval: time.Hour, IRRInterval: time.Hour}
	d := &daemon{cfg: cfg, buf: make([]string, 0, maxFields), routerNames: map[netip.Addr]string{}}
	if err := d.start(); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	ch := make(chan feedMsg, 64)
	go runFeed(addr, cfg.FeedViews, ch, stop, newFeedCtl(), nil)

	// 첫 연결 : 스냅숏 2 건 열림 -> 실시간 철회로 1 건 닫힘 -> 끊김
	waitFeed(t, d, ch, func() bool { return d.st.Reconnects == 1 })
	if v := <-views; v != "views=in-pre,loc-rib" {
		t.Errorf("보낸 views : %q", v)
	}
	if d.st.Opened != 2 || d.st.Closed != 1 || d.es.Len() != 1 || d.st.Bad != 1 || d.st.Snapshot {
		t.Fatalf("첫 연결 뒤 : %+v, 열린 %d", d.st, d.es.Len())
	}
	if err := d.es.Save(d.statePath("events.json")); err != nil {
		t.Fatal(err)
	}
	// 다시 붙음 (5 초 뒤) : 스냅숏에 없으므로 남은 1 건도 닫힘
	waitFeed(t, d, ch, func() bool { return !d.st.Snapshot && d.st.SnapshotClosed == 1 })
	if d.es.Len() != 0 || d.st.Closed != 2 {
		t.Fatalf("두 번째 스냅숏 뒤 : 열린 %d, 닫음 %d", d.es.Len(), d.st.Closed)
	}

	// 기록 파일 : open 2 + close 2
	b, _ := os.ReadFile(d.statePath("events.log"))
	if n := strings.Count(string(b), `"t":"open"`); n != 2 || strings.Count(string(b), `"t":"close"`) != 2 {
		t.Errorf("기록 파일 open %d 줄 :\n%s", n, b)
	}

	// API : 허용 밖 403, status, check
	h := d.apiHandler()
	req := httptest.NewRequest("GET", "/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req) // RemoteAddr 192.0.2.1 = 허용 밖
	if rec.Code != http.StatusForbidden {
		t.Errorf("허용 밖 : %d", rec.Code)
	}
	req.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var st map[string]any
	if json.Unmarshal(rec.Body.Bytes(), &st); rec.Code != 200 || st["vrps"] != float64(1) || st["reconnects"] != float64(1) {
		t.Errorf("status : %d %s", rec.Code, rec.Body)
	}
	req = httptest.NewRequest("GET", "/api/check?prefix=203.0.113.0/24&origin=AS64509", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var ck map[string]any
	if json.Unmarshal(rec.Body.Bytes(), &ck); ck["level"] != "mid" || ck["rpki"] != "invalid-as" || ck["watch"] != true {
		t.Errorf("check : %s", rec.Body)
	}
}

// waitFeed : feed 알림을 처리하며 cond 가 참이 될 때까지 (최대 20 초)
func waitFeed(t *testing.T, d *daemon, ch <-chan feedMsg, cond func() bool) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for !cond() {
		select {
		case m := <-ch:
			d.feed(m)
		case <-deadline:
			t.Fatalf("기다림 끝 : %+v", d.st)
		}
	}
}
