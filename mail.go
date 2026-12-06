// SPDX-License-Identifier: Apache-2.0

package main

// mail.go : 감시 대역 경보 메일 (기존 nms hijack.mail.py 와 같은 규칙, 2026-11-23)
//
// 1 분마다 : 열린 건 중 감시 대역 규칙 (Watch) 이고 예외 (White) 가 아니고 마지막 메일에서 interval (4 시간) 지난 것을
//            감시 대역 구분 (category) 별로 모아 mail.to.<구분> 에게 한 통씩. 받는 사람이 없는 구분은 보내지 않음.
// 메일에 담았다는 표시 (Mailed) 는 보내기가 성공한 뒤에만 (실패면 다음 분에 다시) = hijack.mail.py 11-09 고침과 같음.
// enable = false : 보내지 않고 state/mail.log 에 보낼 내용만 남김. 표시는 보낸 것처럼 (간격을 미리 볼 수 있게).
// 본문 꼴 = hijack.mail.py 와 같음 + 점수 / 근거 줄. AS / 장비 이름은 nms DB 에 있어 쓰지 않음 (라우터는 봉수대 sysName).

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log"
	"mime"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const mailTimeout = time.Minute

// mailJob : 한 통
type mailJob struct {
	category int // 집중 감시 대역 구분 (-1 = 하루 요약)
	to       []string
	subject  string
	body     string
	keys     []evKey // 담은 건 (보낸 뒤 Mailed 표시)
}

// mailResult : 보내기 goroutine -> main
type mailResult struct {
	job mailJob
	at  time.Time
	err error
}

// collectMail : 보낼 것 모으기 (mu 를 잡고 부름)
func (d *daemon) collectMail(now time.Time) []mailJob {
	byCat := map[int][]*Event{}
	for _, e := range d.es.Open() {
		if !e.Watch || e.White || now.Sub(e.Mailed) < d.cfg.Mail.Interval {
			continue
		}
		if len(d.cfg.Mail.To[e.WatchCategory]) == 0 {
			continue
		}
		byCat[e.WatchCategory] = append(byCat[e.WatchCategory], e)
	}
	var jobs []mailJob
	for cat, evs := range byCat {
		job := mailJob{category: cat, to: d.cfg.Mail.To[cat], subject: d.cfg.Mail.Subject, body: mailBody(evs, d.routerNames)}
		for _, e := range evs {
			job.keys = append(job.keys, e.key())
		}
		jobs = append(jobs, job)
	}
	sort.Slice(jobs, func(a, b int) bool { return jobs[a].category < jobs[b].category })
	return jobs
}

// mailBody : hijack.mail.py 꼴 (prefix 마다 머리 줄 + router / peer 마다 한 줄) + 점수 / 근거
func mailBody(evs []*Event, names map[netip.Addr]string) string {
	sort.Slice(evs, func(a, b int) bool {
		if evs[a].Prefix != evs[b].Prefix {
			return evs[a].Prefix.Addr().Less(evs[b].Prefix.Addr()) || (evs[a].Prefix.Addr() == evs[b].Prefix.Addr() && evs[a].Prefix.Bits() < evs[b].Prefix.Bits())
		}
		if evs[a].Origin != evs[b].Origin {
			return evs[a].Origin < evs[b].Origin
		}
		return evs[a].ID < evs[b].ID
	})
	var b strings.Builder
	var last prefixKey
	for _, e := range evs {
		if k := (prefixKey{e.Prefix, e.Origin}); k != last {
			last = k
			fmt.Fprintf(&b, "\n* BGP hijack detected\n  %v AS%d    registered: %v AS%d (%s)\n", e.Prefix, e.Origin, e.WatchPrefix, e.WatchAS, e.WatchDescr)
			fmt.Fprintf(&b, "  score %d (%s) : %s\n", e.Score, e.Level, strings.Join(e.Reasons, " / "))
		}
		name := names[e.Router]
		if name == "" {
			name = e.Router.String()
		}
		fmt.Fprintf(&b, "      %s, BGP Peer %v, AS%d AS Path %s, %s\n", name, e.Peer, e.PeerAS, strings.TrimSpace(e.Path), localTime(e.Last))
	}
	return b.String()
}

// localTime : BMP 시각 (UTC 글자) -> 이 서버 시각 "2006-01-02 15:04:05" (hijack.mail.py 와 같은 꼴)
func localTime(s string) string {
	t, err := time.Parse(bmpTime, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// doMail : 1 분마다 (main 루프). enable 이면 보내기를 goroutine 으로 (true = 보내는 중), 아니면 mail.log 에 남기고 바로 표시
func (d *daemon) doMail(out chan<- mailResult) bool {
	d.mu.Lock()
	jobs := d.collectMail(time.Now())
	d.mu.Unlock()
	if len(jobs) == 0 {
		return false
	}
	if !d.cfg.Mail.Enable {
		for _, j := range jobs {
			err := d.writeMailLog(j)
			d.markMailed(mailResult{job: j, at: time.Now(), err: err})
		}
		return false
	}
	go func(cfg MailConfig) {
		for _, j := range jobs {
			out <- mailResult{job: j, at: time.Now(), err: sendMail(cfg, j)}
		}
		out <- mailResult{} // 끝 표시
	}(d.cfg.Mail)
	return true
}

// markMailed : 성공한 통의 건에 Mailed 표시 (그 사이 닫힌 건은 건너뜀)
func (d *daemon) markMailed(r mailResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.err != nil {
		d.st.MailErr = fmt.Sprintf("category %d : %v", r.job.category, r.err)
		log.Printf("mail failed (will retry next minute) : %s", d.st.MailErr)
		return
	}
	for _, k := range r.job.keys {
		if e := d.es.Get(k); e != nil {
			e.Mailed = r.at
		}
	}
	d.st.Mails++
	d.st.MailErr = ""
	what := "sent"
	if !d.cfg.Mail.Enable {
		what = "written to mail.log (enable = false)"
	}
	log.Printf("mail category %d, %d items, %d recipients : %s", r.job.category, len(r.job.keys), len(r.job.to), what)
}

// writeMailLog : 보내지 않고 state/mail.log 에 (보낼 메일 그대로)
func (d *daemon) writeMailLog(j mailJob) error {
	f, err := os.OpenFile(d.statePath("mail.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "==== %s (not sent) category %d\nTo: %s\nSubject: %s\n%s\n",
		time.Now().Format("2006-01-02 15:04:05"), j.category, strings.Join(j.to, ", "), j.subject, j.body)
	return err
}

// buildMessage : 메일 글 (UTF-8, 본문 base64)
func buildMessage(from mail.Address, to []string, subject, body string, now time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.BEncoding.Encode("UTF-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.Bytes()
}

// sendMail : SMTP 로 한 통 (465 = 처음부터 TLS, 그 밖 = STARTTLS 필수)
func sendMail(cfg MailConfig, j mailJob) error {
	pass, err := readPassFile(cfg.PassFile)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port))
	tlsCfg := &tls.Config{ServerName: cfg.Server}
	var conn net.Conn
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if cfg.Port == 465 {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(mailTimeout))
	c, err := smtp.NewClient(conn, cfg.Server)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if cfg.Port != 465 {
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if err := c.Auth(smtp.PlainAuth("", cfg.User, pass, cfg.Server)); err != nil {
		return err
	}
	if err := c.Mail(cfg.User); err != nil {
		return err
	}
	for _, to := range j.to {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("%s : %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMessage(mail.Address{Name: cfg.FromName, Address: cfg.User}, j.to, j.subject, j.body, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// runMailTest : -mail-test 주소. [mail] server / port / user / password_file 로 한 통 (enable 은 안 봄 = 켜기 전에 시험)
func runMailTest(conf, to string) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if cfg.Mail.User == "" || cfg.Mail.PassFile == "" {
		return fmt.Errorf("[mail] user / password_file is empty")
	}
	j := mailJob{to: []string{to}, subject: "[test] " + cfg.Mail.Subject,
		body: "This is a hijackwatch mail test (" + time.Now().Format("2006-01-02 15:04:05") + ", sender account " + cfg.Mail.User + ").\n"}
	if err := sendMail(cfg.Mail, j); err != nil {
		return err
	}
	logf("sent : %s -> %s (%s:%d)", cfg.Mail.User, to, cfg.Mail.Server, cfg.Mail.Port)
	return nil
}

// readPassFile : 비밀번호 파일 첫 줄 (다른 사람이 읽을 수 있으면 거부)
func readPassFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o027 != 0 { // 그룹 읽기 (640) 까지 허용 = 운영자 그룹이 볼 수 있게 (11-25 사용자), 그룹 쓰기 / 다른 사람은 거부
		return "", fmt.Errorf("%s : mode %o (must be 600 or 640)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line), nil
}

// ---- 하루 요약 ----

// summaryDue : 오늘 요약을 보낼 때인지 (summary_hour 가 지났고 오늘 아직 안 보냄, 스트림이 지금 상태)
func (d *daemon) summaryDue(now time.Time) bool {
	if len(d.cfg.Mail.Summary) == 0 || now.Hour() < d.cfg.Mail.SumHour {
		return false
	}
	b, _ := os.ReadFile(d.statePath("summary.day"))
	return strings.TrimSpace(string(b)) != now.Format("2006-01-02")
}

// summaryJob : 감시 대역 밖 high 묶음 중 처음 시각이 지난 24 시간 안인 것 (없으면 ok = false)
func (d *daemon) summaryJob(now time.Time) (mailJob, bool) {
	d.mu.Lock()
	all := d.es.Suspects()
	d.mu.Unlock()
	since := now.Add(-24 * time.Hour).UTC().Format(bmpTime)
	var b strings.Builder
	n := 0
	for _, s := range all {
		if s.Watch || s.Level != "high" || s.First < since {
			continue
		}
		n++
		fmt.Fprintf(&b, "\n* %v AS%d  score %d, router %d / peer %d, first %s\n  %s\n  AS Path %s\n",
			s.Prefix, s.Origin, s.Score, s.Routers, s.Peers, localTime(s.First), strings.Join(s.Reasons, " / "), strings.TrimSpace(s.Path))
	}
	if n == 0 {
		return mailJob{}, false
	}
	head := fmt.Sprintf("New high suspects outside the intensive watch ranges in the last 24 hours: %d (all open groups: %d)\n", n, len(all))
	return mailJob{category: -1, to: d.cfg.Mail.Summary, subject: d.cfg.Mail.Subject + " (daily summary)", body: head + b.String()}, true
}

// doSummary : 하루 한 번 (1 분마다 봄). 보내거나 (enable) mail.log 에 남기고 오늘 날을 적음
func (d *daemon) doSummary(now time.Time) {
	if !d.summaryDue(now) {
		return
	}
	os.WriteFile(d.statePath("summary.day"), []byte(now.Format("2006-01-02")+"\n"), 0o644)
	j, ok := d.summaryJob(now)
	if !ok {
		log.Printf("daily summary : no new high")
		return
	}
	if !d.cfg.Mail.Enable {
		if err := d.writeMailLog(j); err != nil {
			log.Printf("daily summary mail.log : %v", err)
		}
		log.Printf("daily summary : written to mail.log (enable = false)")
		return
	}
	go func(cfg MailConfig) {
		if err := sendMail(cfg, j); err != nil {
			log.Printf("daily summary mail failed : %v", err)
		} else {
			log.Printf("daily summary mail sent")
		}
	}(d.cfg.Mail)
}
