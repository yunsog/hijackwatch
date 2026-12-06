// SPDX-License-Identifier: Apache-2.0

package main

// webprefix.go : prefix 화면 (기존 nms hijack.py PrefixInfo) = 대시보드 타일 / 목록의 prefix 를 누르면.
//   GET  /prefix?cat=N&pr=P&as=A    그 구분 (회사 / 망 ..) 의 그 prefix 건 목록 + AS Path 그래프 + 응급 조치 (라우터 설정)
//                                   + 하이제킹 관련 AS 에 메일 양식 + 예외 (White List) 등록 / 삭제 + 닫힌 건 (DB) + 보낸 메일 기록
//   POST /prefix                    action = white_register / white_delete / hijack_mail (Operator = 그 구분 / Admin)
// 열린 건이 없으면 (이미 닫힘) DB 의 최근 건으로 그래프 / 메일 양식을 만듦.

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// canWrite : 바꾸기를 할 수 있는지 = Operator / Admin (로그인을 쓰지 않으면 누구나, auth.go).
// Operator 의 구분 검사는 authOnly (scopePost) 가 먼저 함
func (d *daemon) canWrite(r *http.Request) bool { return d.who(r).canWrite() }

// sameOrigin : 다른 사이트에서 보낸 POST 가 아닌지. Origin / Referer 가 있으면 그 host 가
// 요청 Host, X-Forwarded-Host (앞단), [http] origins (앞단 주소 : nms.example.com 등) 중 하나여야
func (d *daemon) sameOrigin(r *http.Request) bool {
	for _, h := range []string{r.Header.Get("Origin"), r.Header.Get("Referer")} {
		if h == "" {
			continue
		}
		u, err := url.Parse(h)
		if err != nil {
			return false
		}
		if u.Host == r.Host || u.Host == r.Header.Get("X-Forwarded-Host") || slices.Contains(d.cfg.Origins, u.Host) {
			return true
		}
		return false
	}
	return true
}

// clientAddr : 요청한 사람의 주소 (기록 / 로그인 잠금용). 바로 붙은 주소가 [http] trusted_proxies 일 때만 X-Forwarded-For 를 믿음
// (아무나 이 헤더를 붙일 수 있음). 믿는 앞단을 오른쪽부터 건너뛰고 처음 나오는 믿지 않는 주소
func (d *daemon) clientAddr(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	xf := r.Header.Get("X-Forwarded-For")
	if xf == "" || !d.trusted(host) {
		return host
	}
	parts := strings.Split(xf, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.TrimSpace(parts[i])
		if a, err := netip.ParseAddr(p); err != nil {
			return host // 모르는 꼴이면 믿지 않음
		} else if !d.trusted(a.String()) || i == 0 {
			return a.String()
		}
	}
	return host
}

// trusted : 주소가 [http] trusted_proxies 안인지
func (d *daemon) trusted(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range d.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// catParam / catForm : 구분 번호 (cat, 예전 주소의 lv 도 받음)
func catParam(q url.Values) int {
	n, _ := strconv.Atoi(cmp.Or(q.Get("cat"), q.Get("lv")))
	return n
}

func catForm(r *http.Request) int { return catParam(r.Form) }

// anyCat : prefixEvents 의 cat = 집중 감시 대역 / 밖 가리지 않고 그 prefix 의 모든 건 (경로 조회 화면)
const anyCat = -1

// prefixEvents : 그 구분의 그 prefix 건 (열린 것, 처음 본 순서). 없으면 DB 의 최근 500 건. names = 건 번호 -> 라우터 이름.
// cat = anyCat 이면 구분 / 감시 대역 밖 가리지 않음
func (d *daemon) prefixEvents(ctx context.Context, cat int, p netip.Prefix) ([]Event, map[uint64]string, bool) {
	names := map[uint64]string{}
	var evs []Event
	d.mu.Lock()
	for _, e := range d.es.open {
		if (cat == anyCat || e.Watch && e.WatchCategory == cat) && e.Prefix == p {
			c := *e
			c.Reasons = slices.Clone(e.Reasons)
			evs = append(evs, c)
			names[e.ID] = d.routerName(e.Router)
		}
	}
	d.mu.Unlock()
	open := len(evs) > 0
	if !open && d.dbw() != nil {
		evs = d.dbPrefixEvents(ctx, cat, p, names)
	}
	slices.SortFunc(evs, func(a, b Event) int { return cmp.Or(cmp.Compare(a.First, b.First), cmp.Compare(a.ID, b.ID)) })
	return evs, names, open
}

// dbPrefixEvents : DB 의 그 prefix 건 (최근 500, cat = anyCat 이면 구분 / 감시 대역 밖 가리지 않음)
func (d *daemon) dbPrefixEvents(ctx context.Context, cat int, p netip.Prefix, names map[uint64]string) []Event {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	where, args := "prefix = ? AND watch = 1 AND watch_category = ?", []any{p.String(), cat}
	if cat == anyCat {
		where, args = "prefix = ?", []any{p.String()}
	}
	rs, err := d.dbw().db.QueryContext(ctx, "SELECT id, router, router_name, peer, peer_as, origin, path, score, level, white, watch, watch_category, watch_prefix, watch_as, watch_descr,"+
		" reasons, time_first, time_last, time_end, end_why FROM event WHERE "+where+" ORDER BY id DESC LIMIT 500", args...)
	if err != nil {
		return nil
	}
	defer rs.Close()
	var out []Event
	for rs.Next() {
		var e Event
		var router, rname, peer, wp, reasons, why string
		var first, last time.Time
		var end *time.Time
		if rs.Scan(&e.ID, &router, &rname, &peer, &e.PeerAS, &e.Origin, &e.Path, &e.Score, &e.Level, &e.White, &e.Watch, &e.WatchCategory, &wp, &e.WatchAS, &e.WatchDescr,
			&reasons, &first, &last, &end, &why) != nil {
			continue
		}
		e.Prefix, e.EndWhy = p, why
		e.Router, _ = netip.ParseAddr(router)
		e.Peer, _ = netip.ParseAddr(peer)
		e.WatchPrefix, _ = netip.ParsePrefix(wp)
		e.Reasons = strings.Split(reasons, "\n")
		e.First, e.Last = first.UTC().Format(bmpTime), last.UTC().Format(bmpTime)
		if end != nil {
			e.End = end.UTC().Format(bmpTime)
		}
		names[e.ID] = cmp.Or(rname, router)
		out = append(out, e)
	}
	return out
}

// webPrefix : GET / POST
func (d *daemon) webPrefix(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
		return
	}
	cat, lang := catForm(r), d.lang(r)
	p, err := netip.ParsePrefix(strings.TrimSpace(r.Form.Get("pr")))
	if err != nil {
		d.render(w, r, "prefix", "", map[string]any{"Title": "Prefix", "Err": tr(lang, "p_bad")})
		return
	}
	p = p.Masked()
	as, _ := parseASText(r.Form.Get("as"))
	self := "prefix?cat=" + strconv.Itoa(cat) + "&pr=" + p.String() + "&as=" + strconv.FormatUint(uint64(as), 10)
	var msg, msgKind string
	var mailResult []string
	if r.Method == http.MethodPost {
		switch {
		case !d.canWrite(r):
			http.Error(w, tr(lang, "no_write_e"), http.StatusForbidden)
			return
		case !d.sameOrigin(r):
			http.Error(w, tr(lang, "cross_site"), http.StatusForbidden)
			return
		}
		switch r.Form.Get("action") {
		case "white_register", "white_delete":
			m := d.doWhite(r, cat, lang)
			// 새로 고침해도 다시 보내지 않게 (PRG). 주소는 상대 (앞단 /hijack/ 아래에서도 맞게 : http.Redirect 는 / 로 바꿈)
			w.Header().Set("Location", self+"&msg="+url.QueryEscape(m))
			w.WriteHeader(http.StatusSeeOther)
			return
		case "hijack_mail":
			mailResult = d.doNotify(r, cat, p, lang)
		}
	}
	if m := r.URL.Query().Get("msg"); m != "" {
		msg, msgKind = m, "info"
		if isFail(lang, m) {
			msgKind = "bad"
		}
	}
	d.renderPrefix(w, r, cat, p, as, msg, msgKind, mailResult)
}

// doWhite : 예외 등록 / 삭제 -> 결과 글 (그 언어로)
func (d *daemon) doWhite(r *http.Request, cat int, lang string) string {
	if d.dbw() == nil {
		return tr(lang, "p_w_nodb")
	}
	wp, err := netip.ParsePrefix(strings.TrimSpace(r.Form.Get("ip")))
	wa, err2 := parseASText(strings.TrimSpace(r.Form.Get("wa")))
	if err != nil || err2 != nil {
		return fmt.Sprintf(tr(lang, "p_w_bad"), r.Form.Get("ip"), r.Form.Get("wa"))
	}
	wp = wp.Masked()
	who := d.actor(r)
	if r.Form.Get("action") == "white_register" {
		if err := addWhite(d.dbw().db, wp, wa, cat, strings.TrimSpace(r.Form.Get("name")), who); err != nil {
			return tr(lang, "fail") + err.Error()
		}
		d.kickWatch()
		return fmt.Sprintf(tr(lang, "p_w_added"), wp.String(), asText(wa))
	}
	if x, err := strconv.Atoi(r.Form.Get("wcat")); err == nil {
		cat = x // 등록된 예외의 구분 (다른 구분 화면에서 등록한 것일 수 있음)
	}
	n, err := delWhite(d.dbw().db, wp, wa, cat, who)
	if err != nil {
		return tr(lang, "fail") + err.Error()
	}
	d.kickWatch()
	if n == 0 {
		return fmt.Sprintf(tr(lang, "p_w_none"), wp.String(), asText(wa))
	}
	return fmt.Sprintf(tr(lang, "p_w_deleted"), wp.String(), asText(wa))
}

// doNotify : 메일 양식 -> 보내기
func (d *daemon) doNotify(r *http.Request, cat int, p netip.Prefix, lang string) []string {
	who := d.actor(r)
	req := notifyReq{Prefix: p.String(), Category: cat, Subject: r.Form.Get("mail_subject"), Origin: r.Form.Get("mail_origin"),
		Transit: r.Form.Get("mail_transit"), Who: who, Lang: lang}
	for _, s := range r.Form["mail_as"] {
		a, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			continue
		}
		var to []string
		for _, e := range strings.Split(r.Form.Get("mail_to_"+s), ",") {
			if e = strings.TrimSpace(e); e != "" {
				to = append(to, e)
			}
		}
		req.Items = append(req.Items, notifyItem{AS: uint32(a), Role: r.Form.Get("mail_role_" + s), To: to})
	}
	if req.Subject == "" || req.Origin == "" || req.Transit == "" {
		return []string{tr(lang, "p_mail_empty")}
	}
	return d.notifySend(req)
}

// prefixRows : 건 -> 표 줄 (data Rows, 최근 update 순) + AS Path 그래프 (Graph / GraphN). prefix 화면과 경로 조회 화면이 같이 씀
func (d *daemon) prefixRows(data map[string]any, evs []Event, rnames map[uint64]string, names *ASNames, lang string) {
	var rows []webRow
	var graph []graphRow
	for i := range evs {
		e := &evs[i]
		row := webRow{Prefix: e.Prefix.String(), Origin: asText(e.Origin), OriginNum: e.Origin, OriginName: names.Short(e.Origin),
			Router: rnames[e.ID], Peer: e.Peer.String(), PeerAS: asText(e.PeerAS), PeerName: names.Short(e.PeerAS), Cat: e.WatchCategory, Watch: e.Watch,
			Path: strings.TrimSpace(e.Path), Score: e.Score, Level: e.Level, Reasons: e.Reasons, RScore: e.RScore, First: localTime(e.First), Last: localTime(e.Last),
			End: localTime(e.End), Why: endWhyName(e.EndWhy, lang), White: e.White}
		// 기간 = 지금 (닫힌 건은 닫힌 시각) - 발생 (11-26 사용자 : "마지막" 칸 대신, /watch 와 같게)
		until := time.Now()
		if t, err := time.Parse(bmpTime, e.End); err == nil {
			until = t
		}
		row.Dur = durText(e.First, until, lang)
		if e.Watch { // 감시 대역 밖 건은 감시 칸을 비움
			row.WPrefix, row.WAS, row.WDescr = e.WatchPrefix.String(), asText(e.WatchAS), e.WatchDescr
		}
		rows = append(rows, row)
		graph = append(graph, graphRow{Origin: e.Origin, Path: e.Path})
	}
	slices.SortStableFunc(rows, func(a, b webRow) int { return cmp.Compare(b.Last, a.Last) })
	data["Rows"] = rows
	// AS Path 그래프 (이름 : 정상 소유 AS 는 감시 목록 설명)
	var owner uint32
	var ownerDescr string
	for i := range evs {
		if evs[i].Watch {
			owner, ownerDescr = evs[i].WatchAS, evs[i].WatchDescr
			break
		}
	}
	data["Graph"] = pathGraph(graph, func(a string) string {
		n, err := strconv.ParseUint(a, 10, 32)
		if err != nil {
			return ""
		}
		if uint32(n) == owner && ownerDescr != "" {
			return ownerDescr
		}
		return names.Short(uint32(n))
	}, lang)
	data["GraphN"] = len(graph)
}

// renderPrefix : 화면 만들기
func (d *daemon) renderPrefix(w http.ResponseWriter, r *http.Request, cat int, p netip.Prefix, as uint32, msg, msgKind string, mailResult []string) {
	ctx, lang := r.Context(), d.lang(r)
	evs, rnames, open := d.prefixEvents(ctx, cat, p)
	ver := "IPv4"
	if p.Addr().Is6() {
		ver = "IPv6"
	}
	d.mu.Lock()
	names, watch := d.asn, d.j.watch
	d.mu.Unlock()
	vs := map[bool]string{false: "4", true: "6"}[p.Addr().Is6()]
	data := map[string]any{"Title": fmt.Sprintf(tr(lang, "p_title"), d.categoryName(cat, lang), ver, p.String()), "Cat": cat, "V": vs, "Prefix": p.String(),
		"AS": as, "Msg": msg, "MsgKind": msgKind, "MailResult": mailResult, "Write": d.canWrite(r), "Open": open, "ListPrefix": p.String()}
	if !open && len(evs) > 0 {
		data["Recent"] = tr(lang, "chk_db")
	}
	d.prefixRows(data, evs, rnames, names, lang)
	// 응급 조치
	if m, err := mitigation(d.cfg.MitigDir, cat, p); err != nil {
		data["MitigErr"] = err.Error()
	} else if m != nil {
		data["Mitig"] = m
	}
	// AS 에 메일
	info := notifyInfo{Prefix: p.String(), Company: cmp.Or(d.cfg.Mail.Company[cat], d.cfg.Mail.Company[0]), Sign: d.cfg.Mail.FromName}
	targets := notifyTargets(evs, &info)
	if len(targets) > 0 {
		ases := make([]uint32, len(targets))
		for i, t := range targets {
			ases[i] = t.AS
		}
		found := lookupContacts(ctx, ases)
		for i := range targets {
			targets[i].Name, targets[i].Emails = names.Short(targets[i].AS), found[targets[i].AS]
		}
		subject, bodyO, bodyT := notifyTexts(info)
		if mailResult != nil { // 보낸 뒤 = 고친 글 그대로
			subject, bodyO, bodyT = r.Form.Get("mail_subject"), r.Form.Get("mail_origin"), r.Form.Get("mail_transit")
		}
		data["Targets"], data["MailSubject"], data["MailOrigin"], data["MailTransit"] = targets, subject, bodyO, bodyT
		data["MailOn"] = d.cfg.Mail.Enable
	}
	// 예외 (White List) : 이 prefix 를 덮는 그 AS 의 예외가 있으면 삭제, 없으면 등록 양식
	if wl, ok := watch.WhiteFor(p, as); ok && as != 0 {
		data["White"] = map[string]any{"Prefix": wl.Prefix.String(), "AS": wl.AS, "Name": wl.Descr, "Category": wl.Category}
	}
	data["WhiteName"] = names.Short(as)
	// 닫힌 건 / 보낸 메일 (DB)
	if d.dbw() != nil {
		if t, err := d.historyPage(ctx, lang, "prefix = ? AND watch = 1 AND watch_category = ? AND time_end IS NOT NULL", []any{p.String(), cat}, 0,
			"/history?cat="+strconv.Itoa(cat)); err == nil && t.Total > 0 {
			t.Title, t.Icon = fmt.Sprintf(tr(lang, "p_closed"), len(t.Rows)), "clock"
			t.Prev, t.Next, t.Pages = "", "", 1
			data["Closed"] = t
		}
		if t, err := d.incidentPage(ctx, "prefix = ?", []any{p.String()}, 0, "/history?k=real"); err == nil && t.Total > 0 {
			t.Prev, t.Next, t.Pages = "", "", 1
			data["Real"] = t
		}
		if h, err := notifyHistory(ctx, d.dbw().db, p.String()); err == nil && len(h) > 0 {
			data["Sent"] = h
		}
	}
	d.render(w, r, "prefix", "w"+strconv.Itoa(cat)+"-"+vs, data) // 왼쪽 메뉴 = 그 구분의 IPv4 / IPv6 (11-26 : 전에는 밝힌 것 없음)
}
