// SPDX-License-Identifier: Apache-2.0

package main

// notify.go : 하이제킹 관련 AS 에 메일 (기존 nms hijack.py Notify 와 같은 규칙).
//   대상 = origin AS (정상 소유 AS 아님, 공인 AS) = 하이제킹 중단 요청 / AS Path 위의 AS (origin / 소유 AS 아님, 공인) = 경로 차단 요청
//   연락처 = RIPEstat abuse-contact-finder -> (한국 AS = nic.or.kr 만 나오면) KISA whois -> RDAP (rdap.org) -> APNIC whois,
//           RIR / NIR 공용 주소는 뺌. 화면에서 고칠 수 있음. 한 번에 20 AS 까지.
//   보내기 = [mail] SMTP (enable = false 면 보내지 않고 state/notify.log 에만). 기록 = DB notify_log (DB 를 쓸 때)

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	notifyMax     = 20             // 한 번에 보내는 AS 수
	contactTTL    = 24 * time.Hour // 연락처 캐시
	contactWait   = 8 * time.Second
	contactReadMx = 1 << 20
)

const notifyLogSchema = `CREATE TABLE IF NOT EXISTS notify_log (
  id      BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
  time    DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
  prefix  VARCHAR(49)      NOT NULL,
  category TINYINT UNSIGNED NOT NULL,
  asn     INT UNSIGNED     NOT NULL,
  role    VARCHAR(8)       NOT NULL,
  mail_to VARCHAR(1024)    NOT NULL,
  subject VARCHAR(255)     NOT NULL,
  result  VARCHAR(255)     NOT NULL,
  who     VARCHAR(64)      NOT NULL DEFAULT '',
  KEY k_prefix (prefix),
  KEY k_time (time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

var reEmail = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
var reEmailIn = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// registryDomains : RIR / NIR 공용 주소 (사업자 주소가 아님)
var registryDomains = []string{"nic.or.kr", "apnic.net", "ripe.net", "arin.net", "lacnic.net", "afrinic.net",
	"nic.ad.jp", "twnic.net.tw", "twnic.tw", "cnnic.cn", "idnic.net", "vnnic.vn", "irinn.in"}

func isRegistry(e string) bool {
	_, dom, _ := strings.Cut(e, "@")
	for _, r := range registryDomains {
		if strings.HasSuffix(dom, r) {
			return true
		}
	}
	return false
}

// isPublicASN : 공인 AS (문서용 / 사설 / AS_TRANS / 예약 아님, 기존과 같음)
func isPublicASN(a uint32) bool {
	return (a > 0 && a < 64496 && a != 23456) || (a >= 131072 && a < 4200000000)
}

// notifyTarget : 메일 받을 AS
type notifyTarget struct {
	Role   string // origin / transit
	AS     uint32
	Name   string
	Emails []string
}

// notifyInfo : 메일 글에 넣을 것
type notifyInfo struct {
	Prefix, OwnerPrefix, OwnerDescr string
	OwnerAS                         uint32
	Origins                         []uint32
	Paths                           []string
	First                           string // 처음 본 시각 (이 서버 시각)
	Company, Sign                   string
}

// notifyTargets : 건들 (처음 본 순서) -> 대상 AS. 기존 Notify 와 같은 순서 (origin 먼저, 그다음 경로에 나온 순서)
func notifyTargets(evs []Event, info *notifyInfo) []notifyTarget {
	if len(evs) == 0 {
		return nil
	}
	owner := evs[0]
	info.OwnerPrefix, info.OwnerAS, info.OwnerDescr = owner.WatchPrefix.String(), owner.WatchAS, owner.WatchDescr
	var origins, transits []uint32
	for _, e := range evs {
		if e.Origin != info.OwnerAS && !slices.Contains(origins, e.Origin) {
			origins = append(origins, e.Origin)
		}
		p := strings.TrimSpace(e.Path)
		if !slices.Contains(info.Paths, p) {
			info.Paths = append(info.Paths, p)
		}
		if t := localTime(e.First); info.First == "" || t < info.First {
			info.First = t
		}
	}
	for _, p := range info.Paths {
		for _, tok := range strings.Fields(p) {
			n, err := strconv.ParseUint(tok, 10, 32)
			a := uint32(n)
			if err != nil || a == info.OwnerAS || slices.Contains(origins, a) || slices.Contains(transits, a) || !isPublicASN(a) {
				continue
			}
			transits = append(transits, a)
		}
	}
	var out []notifyTarget
	for _, a := range origins {
		if isPublicASN(a) {
			info.Origins = append(info.Origins, a)
			out = append(out, notifyTarget{Role: "origin", AS: a})
		}
	}
	for _, a := range transits {
		out = append(out, notifyTarget{Role: "transit", AS: a})
	}
	return out
}

// notifyTexts : 제목 / origin 글 / transit 글 ({asn} = 받는 AS 번호). 기존 Notify 와 같은 글
func notifyTexts(i notifyInfo) (subject, origin, transit string) {
	var ors []string
	for _, a := range i.Origins {
		ors = append(ors, "AS"+strconv.FormatUint(uint64(a), 10))
	}
	originStr := strings.Join(ors, ", ")
	var paths []string
	for _, p := range i.Paths[:min(5, len(i.Paths))] {
		paths = append(paths, "    "+p)
	}
	info := fmt.Sprintf(`  Hijacked prefix     : %s
  Legitimate prefix   : %s
  Legitimate origin   : AS%d (%s)
  Unauthorized origin : %s
  First detected      : %s (%s)
  Observed AS path(s) :
%s`, i.Prefix, i.OwnerPrefix, i.OwnerAS, i.OwnerDescr, originStr, i.First, time.Now().Format("MST, UTC-07:00"), strings.Join(paths, "\n"))
	subject = "[BGP Hijack] Unauthorized announcement of " + i.Prefix + " - AS{asn}"
	origin = fmt.Sprintf(`Dear AS{asn} Network Operations / Abuse Team,

We have detected that your network (AS{asn}) is originating the prefix %s.
This address space is registered to AS%d (%s), and AS{asn} is NOT authorized to announce it.

%s

Please STOP announcing this prefix immediately, and check your BGP configuration
(redistribution, static routes, prefix-lists, route-maps) for the cause.
If you believe this announcement is legitimate, please reply with the authorization (LOA) details.

Best regards,
%s
%s
`, i.Prefix, i.OwnerAS, i.OwnerDescr, info, i.Sign, i.Company)
	transit = fmt.Sprintf(`Dear AS{asn} Network Operations / Abuse Team,

We have detected a BGP hijack of %s, and your network (AS{asn}) is on the AS path propagating it.
The prefix is registered to AS%d (%s), but it is being originated by %s without authorization.

%s

Please BLOCK (filter) this announcement from %s on your BGP sessions as soon as possible,
and contact the customer/peer that is sending it to you.

Best regards,
%s
%s
`, i.Prefix, i.OwnerAS, i.OwnerDescr, originStr, info, originStr, i.Sign, i.Company)
	return
}

// ---- 연락처 찾기 ----

type contactCache struct {
	mu sync.Mutex
	m  map[uint32]contactEntry
}

type contactEntry struct {
	emails []string
	at     time.Time
}

var contacts = &contactCache{m: map[uint32]contactEntry{}}

// lookupContacts : 여러 AS 를 같이 (8 개씩), 캐시 24 시간
func lookupContacts(ctx context.Context, ases []uint32) map[uint32][]string {
	out := map[uint32][]string{}
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, a := range ases {
		contacts.mu.Lock()
		c, ok := contacts.m[a]
		contacts.mu.Unlock()
		if ok && time.Since(c.at) < contactTTL {
			out[a] = c.emails
			continue
		}
		wg.Add(1)
		go func(a uint32) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			e := asContact(ctx, a)
			mu.Lock()
			out[a] = e
			mu.Unlock()
			contacts.mu.Lock()
			contacts.m[a] = contactEntry{e, time.Now()}
			contacts.mu.Unlock()
		}(a)
	}
	wg.Wait()
	return out
}

// asContact : 한 AS 의 사업자 메일 (기존 ASContact 순서)
func asContact(ctx context.Context, a uint32) []string {
	as := "AS" + strconv.FormatUint(uint64(a), 10)
	var emails []string
	kr := false
	var ripe struct {
		Data struct {
			Abuse []string `json:"abuse_contacts"`
		} `json:"data"`
	}
	if httpJSON(ctx, "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource="+as+"&sourceapp=hijackwatch", &ripe) == nil {
		for _, e := range ripe.Data.Abuse {
			e = strings.ToLower(strings.TrimSpace(e))
			kr = kr || strings.HasSuffix(e, "nic.or.kr")
			if !isRegistry(e) {
				emails = append(emails, e)
			}
		}
	}
	if len(emails) == 0 && kr {
		emails = notRegistry(whoisEmails(ctx, "whois.kisa.or.kr", as))
	}
	if len(emails) == 0 {
		var rdap map[string]any
		if httpJSON(ctx, "https://rdap.org/autnum/"+strconv.FormatUint(uint64(a), 10), &rdap) == nil {
			var found []string
			rdapEmails(rdap, &found)
			emails = notRegistry(found)
		}
	}
	if len(emails) == 0 {
		emails = notRegistry(whoisEmails(ctx, "whois.apnic.net", as))
	}
	var out []string
	for _, e := range emails {
		if reEmail.MatchString(e) && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func notRegistry(in []string) []string {
	var out []string
	for _, e := range in {
		if !isRegistry(e) {
			out = append(out, e)
		}
	}
	return out
}

func httpJSON(ctx context.Context, url string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, contactWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "hijackwatch/"+version)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s : %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, contactReadMx)).Decode(v)
}

// rdapEmails : RDAP entities (안쪽까지) 의 abuse / noc / technical 메일
func rdapEmails(m map[string]any, found *[]string) {
	ents, _ := m["entities"].([]any)
	for _, x := range ents {
		ent, ok := x.(map[string]any)
		if !ok {
			continue
		}
		var roles []string
		if rs, ok := ent["roles"].([]any); ok {
			for _, r := range rs {
				if s, ok := r.(string); ok {
					roles = append(roles, s)
				}
			}
		}
		want := slices.Contains(roles, "abuse") || slices.Contains(roles, "noc") || slices.Contains(roles, "technical")
		if vc, ok := ent["vcardArray"].([]any); ok && len(vc) > 1 && want {
			items, _ := vc[1].([]any)
			for _, it := range items {
				f, ok := it.([]any)
				if ok && len(f) > 3 && f[0] == "email" {
					if s, ok := f[3].(string); ok {
						*found = append(*found, strings.ToLower(strings.TrimSpace(s)))
					}
				}
			}
		}
		rdapEmails(ent, found)
	}
}

// whoisEmails : whois (TCP 43) 응답 안의 메일 주소
func whoisEmails(ctx context.Context, server, query string) []string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, query+"\r\n"); err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(io.LimitReader(c, contactReadMx))
	for sc.Scan() {
		for _, e := range reEmailIn.FindAllString(sc.Text(), -1) {
			out = append(out, strings.ToLower(e))
		}
	}
	return out
}

// ---- 보내기 ----

// notifySend : 고른 AS 에 보냄. 결과 줄 (AS 마다 하나)
type notifyReq struct {
	Prefix   string
	Category int // 집중 감시 대역 구분
	Subject  string
	Origin   string
	Transit  string
	Items    []notifyItem
	Who      string
	Lang     string // 화면 결과 글의 언어 (i18n.go). DB 기록 (notify) 은 영어
}

type notifyItem struct {
	AS   uint32
	Role string
	To   []string
}

// notifySend : 보내기 -> 화면 결과 글 (r.Lang). 결과마다 DB notify 에 한국어로 남김 (전과 같음)
func (d *daemon) notifySend(r notifyReq) []string {
	var out []string
	for i, it := range r.Items {
		if i >= notifyMax {
			out = append(out, fmt.Sprintf(tr(r.Lang, "n_max"), notifyMax))
			break
		}
		as := strconv.FormatUint(uint64(it.AS), 10)
		var bad []string
		for _, e := range it.To {
			if !reEmail.MatchString(e) {
				bad = append(bad, e)
			}
		}
		if len(it.To) == 0 || len(bad) > 0 {
			out = append(out, fmt.Sprintf(tr(r.Lang, "n_bad"), as, strings.Join(bad, ", ")))
			continue
		}
		body := r.Transit
		if it.Role == "origin" {
			body = r.Origin
		}
		subject := strings.ReplaceAll(r.Subject, "{asn}", as)
		body = strings.ReplaceAll(body, "{asn}", as)
		key, detail := "n_sent", "" // 결과 = 사전 키 + 오류 글
		if !d.cfg.Mail.Enable {
			key = "n_off"
			err := appendFile(d.statePath("notify.log"), fmt.Sprintf("==== %s (not sent) %s AS%s %s\nTo: %s\nSubject: %s\n\n%s\n",
				time.Now().Format("2006-01-02 15:04:05"), r.Prefix, as, it.Role, strings.Join(it.To, ", "), subject, body))
			if err != nil {
				key, detail = "n_logfail", err.Error()
			}
		} else if err := sendMail(d.cfg.Mail, mailJob{to: it.To, subject: subject, body: body}); err != nil {
			key, detail = "fail", err.Error()
		}
		out = append(out, fmt.Sprintf("AS%s (%s) : %s", as, strings.Join(it.To, ", "), tr(r.Lang, key)+detail))
		if d.dbw() != nil {
			d.notifyLog(r, it, subject, tr("en", key)+detail)
		}
	}
	if len(out) == 0 {
		out = append(out, tr(r.Lang, "n_none"))
	}
	return out
}

func (d *daemon) notifyLog(r notifyReq, it notifyItem, subject, result string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d.dbw().db.ExecContext(ctx, "INSERT INTO notify_log (prefix, category, asn, role, mail_to, subject, result, who) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		r.Prefix, r.Category, it.AS, it.Role, cut(strings.Join(it.To, ", "), 1024), cut(subject, 255), cut(result, 255), cut(r.Who, 64))
}

// notifyHistory : 이 prefix 에 보낸 기록 (최근 50)
func notifyHistory(ctx context.Context, db *sql.DB, prefix string) ([]map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rs, err := db.QueryContext(ctx, "SELECT time, asn, role, mail_to, result, who FROM notify_log WHERE prefix = ? ORDER BY id DESC LIMIT 50", prefix)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []map[string]string
	for rs.Next() {
		var t time.Time
		var as uint32
		var role, to, result, who string
		if err := rs.Scan(&t, &as, &role, &to, &result, &who); err != nil {
			return out, err
		}
		out = append(out, map[string]string{"Time": t.Local().Format("2006-01-02 15:04:05"), "AS": "AS" + strconv.FormatUint(uint64(as), 10),
			"Role": role, "To": to, "Result": result, "Who": who})
	}
	return out, rs.Err()
}

func appendFile(path, s string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(s)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
