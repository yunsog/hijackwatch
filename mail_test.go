// SPDX-License-Identifier: Apache-2.0

package main

// mail_test.go : 메일 모으기 / 본문 / mail.log (보내지 않음) / 메시지 꼴 시험

import (
	"encoding/base64"
	"io"
	"mime"
	"net/mail"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMailCollect(t *testing.T) {
	j := testJudge(t)
	dir := t.TempDir()
	j.cfg.StateDir = dir
	j.cfg.Mail = MailConfig{Interval: 4 * time.Hour, Subject: "BGP 하이제킹 발생 경보", To: map[int][]string{1: {"noc@example.com"}}}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), buf: make([]string, 0, maxFields), routerNames: map[netip.Addr]string{mustAddr("192.0.2.1"): "R1"}}
	buf := make([]string, 0, maxFields)
	feed := func(set map[int]string) {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	feed(map[int]string{16: "64509", 14: " 64502 64509"})                                // 감시 대역 (level 1) 탈취
	feed(map[int]string{16: "64509", 14: " 64502 64509", 7: "198.51.100.2"})             // 같은 것, 다른 peer
	feed(map[int]string{10: "203.0.113.128", 11: "25", 16: "64509", 14: " 64502 64509"}) // 예외 (white) = 메일 안 함
	feed(map[int]string{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"})        // 감시 밖 RPKI invalid = 메일 안 함
	if d.es.Len() != 4 {
		t.Fatalf("열린 건 %d", d.es.Len())
	}
	now := time.Now()
	jobs := d.collectMail(now)
	if len(jobs) != 1 || len(jobs[0].keys) != 2 || jobs[0].category != 1 {
		t.Fatalf("모으기 : %+v", jobs)
	}
	body := jobs[0].body
	for _, want := range []string{"* BGP hijack detected", "203.0.113.0/24 AS64509    registered: 203.0.113.0/24 AS64501 (우리)", "R1, BGP Peer 198.51.100.1, AS64501 AS Path 64502 64509", "score 180 (mid)"} {
		if !strings.Contains(body, want) {
			t.Errorf("본문에 %q 없음 :\n%s", want, body)
		}
	}
	if strings.Count(body, "* BGP hijack detected") != 1 {
		t.Errorf("같은 (prefix, origin) 은 머리 한 번 :\n%s", body)
	}
	// enable = false : mail.log 에 남기고 표시 -> 4 시간 안에는 다시 안 모음
	if busy := d.doMail(nil); busy {
		t.Error("enable = false 인데 보내는 중")
	}
	b, err := os.ReadFile(d.statePath("mail.log"))
	if err != nil || !strings.Contains(string(b), "(not sent) category 1") || !strings.Contains(string(b), "To: noc@example.com") {
		t.Errorf("mail.log : %v\n%s", err, b)
	}
	if jobs := d.collectMail(time.Now()); len(jobs) != 0 {
		t.Errorf("표시 뒤 다시 모음 : %d", len(jobs))
	}
	if jobs := d.collectMail(time.Now().Add(5 * time.Hour)); len(jobs) != 1 {
		t.Errorf("4 시간 뒤 다시 모아야 함 : %d", len(jobs))
	}
	// 받는 사람이 없는 level 은 보내지 않음
	d.cfg.Mail.To = map[int][]string{2: {"x@example.com"}}
	if jobs := d.collectMail(time.Now().Add(5 * time.Hour)); len(jobs) != 0 {
		t.Errorf("받는 사람 없는 level : %d", len(jobs))
	}
}

func TestBuildMessage(t *testing.T) {
	msg := buildMessage(mail.Address{Name: "IP NOC", Address: "noc@example.com"}, []string{"a@example.com", "b@example.com"},
		"BGP 하이제킹 발생 경보", strings.Repeat("본문 줄\n", 50), time.Unix(0, 0))
	m, err := mail.ReadMessage(strings.NewReader(string(msg)))
	if err != nil {
		t.Fatal(err)
	}
	dec := new(mime.WordDecoder)
	subj, _ := dec.DecodeHeader(m.Header.Get("Subject"))
	if subj != "BGP 하이제킹 발생 경보" || m.Header.Get("To") != "a@example.com, b@example.com" {
		t.Errorf("머리 : %q %q", subj, m.Header.Get("To"))
	}
	rawb, _ := io.ReadAll(m.Body)
	raw := string(rawb)
	body, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(raw, "\r\n", ""))
	if err != nil || string(body) != strings.Repeat("본문 줄\n", 50) {
		t.Errorf("본문 : %v", err)
	}
}

func TestReadPassFile(t *testing.T) {
	p := t.TempDir() + "/pass"
	os.WriteFile(p, []byte("secret\nx\n"), 0o644)
	if _, err := readPassFile(p); err == nil {
		t.Error("644 인데 읽음")
	}
	for _, m := range []os.FileMode{0o660, 0o604} {
		os.Chmod(p, m)
		if _, err := readPassFile(p); err == nil {
			t.Errorf("%o 인데 읽음", m)
		}
	}
	for _, m := range []os.FileMode{0o600, 0o640} {
		os.Chmod(p, m)
		if s, err := readPassFile(p); err != nil || s != "secret" {
			t.Errorf("%o : %q %v", m, s, err)
		}
	}
}

func TestSuspectsSummary(t *testing.T) {
	j := testJudge(t)
	j.cfg.StateDir = t.TempDir()
	j.cfg.Mail = MailConfig{Subject: "S", Summary: []string{"sum@example.com"}, SumHour: 9}
	j.hist = NewHistory(hourOf(time.Now()) - 40*24) // 11-27 : high = 200 이상 -> 감시 밖 표본은 BGP New Origin (+200)
	j.hist.See(mustPrefix("198.51.100.0/23"), 64999, hourOf(time.Now())-1)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), routerNames: map[netip.Addr]string{}}
	buf := make([]string, 0, maxFields)
	now := time.Now().UTC().Format(bmpTime)
	for _, set := range []map[int]string{
		{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503", 9: now},                    // 감시 밖 RPKI invalid + BGP New Origin (high)
		{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503", 9: now, 7: "198.51.100.9"}, // 같은 묶음, 다른 peer
		{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503", 9: now, 4: "192.0.2.2"},    // 다른 router
		{16: "64509", 14: " 64502 64509", 9: now},                                            // 감시 대역 (요약에 안 들어감)
	} {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	ss := d.es.Suspects() // 점수 순 : 감시 밖 280 (New Origin + Invalid), 감시 대역 200 (오류 + Unknown + Invalid)
	if len(ss) != 2 || ss[1].Score != 200 || ss[0].Peers != 3 || ss[0].Routers != 2 || ss[0].Level != "high" {
		t.Fatalf("묶음 : %d, %+v / %+v", len(ss), ss[0], ss[len(ss)-1])
	}
	at9 := time.Date(2026, 11, 24, 10, 0, 0, 0, time.Local)
	if !d.summaryDue(at9) || d.summaryDue(at9.Add(-2*time.Hour)) {
		t.Error("summaryDue (9 시 전 / 뒤)")
	}
	jb, ok := d.summaryJob(time.Now())
	if !ok || !strings.Contains(jb.body, "high suspects outside the intensive watch ranges in the last 24 hours: 1") || !strings.Contains(jb.body, "198.51.100.0/23 AS64503") || strings.Contains(jb.body, "203.0.113.0/24") {
		t.Errorf("요약 : %v\n%s", ok, jb.body)
	}
	d.doSummary(at9) // enable = false : mail.log + summary.day
	if d.summaryDue(at9) {
		t.Error("보낸 날에 또 보냄")
	}
	if b, _ := os.ReadFile(d.statePath("mail.log")); !strings.Contains(string(b), "sum@example.com") {
		t.Errorf("mail.log :\n%s", b)
	}
}
