// SPDX-License-Identifier: Apache-2.0

package main

// websettings.go : 설정 화면 = 감시 목록 (DB watch_list) 관리 (11-25 사용자)
//
//   GET  /settings?kind=reg|white&cat=N&v=4|6&q=찾기&p=쪽&edit=id   목록 (100 줄씩) + 넣기 / 고치기 양식 + 최근 바꾼 기록
//   POST /settings  action = add / update / delete                  바꾸기 (Admin + 같은 사이트, 끝나면 목록으로 = PRG). 화면 전체가 Admin 만 (auth.go)
//
// 찾기 q : IP / prefix 면 그 주소를 덮는 줄 (지금 쓰는 목록에서 찾아 번호로), AS 번호면 그 AS, 아니면 설명 / prefix 앞부분.
// 바꾼 뒤 kickWatch = 몇 초 안에 판정에 들어감. 기록 = watch_log (who = 화면 주소).

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// settingsForm : 넣기 / 고치기 양식 값
type settingsForm struct {
	ID     uint32 // 0 = 넣기
	Kind   string
	Prefix string
	AS     string
	Cat    int
	Descr  string
}

// webSettings : GET / POST /settings
func (d *daemon) webSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodPost {
		lang := d.lang(r)
		switch {
		case !d.canWrite(r):
			http.Error(w, tr(lang, "no_write_admin"), http.StatusForbidden)
			return
		case !d.sameOrigin(r):
			http.Error(w, tr(lang, "cross_site"), http.StatusForbidden)
			return
		}
		m := d.doSettings(r, lang)
		// 새로 고침해도 다시 보내지 않게 (PRG). 상대 주소 (앞단 /hijack/ 아래에서도 맞게)
		w.Header().Set("Location", "settings?"+settingsQuery(r.Form, "")+"&msg="+url.QueryEscape(m))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	d.renderSettings(w, r)
}

// settingsQuery : 목록 거르기 값 (돌아갈 주소). page = "" 이면 쪽은 뺌
func settingsQuery(f url.Values, page string) string {
	v := url.Values{}
	for _, k := range []string{"kind", "cat", "v", "q"} {
		if s := f.Get("f_" + k); s != "" { // POST 양식은 f_ 를 붙여 보냄
			v.Set(k, s)
		} else if s := f.Get(k); s != "" && f.Get("action") == "" {
			v.Set(k, s)
		}
	}
	if page != "" {
		v.Set("p", page)
	}
	if v.Get("kind") == "" {
		v.Set("kind", "reg")
	}
	return v.Encode()
}

// doSettings : 넣기 / 고치기 / 지우기 -> 결과 글 (그 언어로)
func (d *daemon) doSettings(r *http.Request, lang string) string {
	if d.dbw() == nil {
		return tr(lang, "set_nodb")
	}
	who := d.actor(r)
	action := r.Form.Get("action")
	if action == "delete" {
		id, err := strconv.ParseUint(r.Form.Get("id"), 10, 32)
		if err != nil {
			return fmt.Sprintf(tr(lang, "set_bad_id"), r.Form.Get("id"))
		}
		old, err := delWatchRow(d.dbw().db, uint32(id), who)
		if err != nil {
			return tr(lang, "fail") + err.Error()
		}
		d.kickWatch()
		return fmt.Sprintf(tr(lang, "set_deleted"), old.Kind, old.Prefix, old.AS, d.categoryName(old.Cat, lang))
	}
	kind, p, as, cat, descr, msg := d.settingsValues(r.Form, lang)
	if msg != "" {
		return msg
	}
	switch action {
	case "add":
		if err := addWatchRow(d.dbw().db, kind, p, as, cat, descr, who); err != nil {
			if strings.Contains(err.Error(), "Duplicate") {
				return fmt.Sprintf(tr(lang, "set_dup"), kind, p.String(), asText(as), d.categoryName(cat, lang))
			}
			return tr(lang, "fail") + err.Error()
		}
		d.kickWatch()
		return fmt.Sprintf(tr(lang, "set_added"), kind, p.String(), asText(as), d.categoryName(cat, lang))
	case "update":
		id, err := strconv.ParseUint(r.Form.Get("id"), 10, 32)
		if err != nil {
			return fmt.Sprintf(tr(lang, "set_bad_id"), r.Form.Get("id"))
		}
		if err := updateWatchRow(d.dbw().db, uint32(id), p, as, cat, descr, who); err != nil {
			if strings.Contains(err.Error(), "Duplicate") {
				return fmt.Sprintf(tr(lang, "set_dup2"), p.String(), asText(as), d.categoryName(cat, lang))
			}
			return tr(lang, "fail") + err.Error()
		}
		d.kickWatch()
		return fmt.Sprintf(tr(lang, "set_updated"), id, p.String(), asText(as), d.categoryName(cat, lang))
	}
	return fmt.Sprintf(tr(lang, "set_bad_req"), action)
}

// settingsValues : 양식 값 검사. 틀리면 msg ("잘못 .." = 화면에 빨갛게, isFail)
func (d *daemon) settingsValues(f url.Values, lang string) (kind string, p netip.Prefix, as uint32, cat int, descr, msg string) {
	kind = f.Get("wkind")
	if kind != "reg" && kind != "white" {
		return kind, p, 0, 0, "", fmt.Sprintf(tr(lang, "set_bad_kind"), kind)
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(f.Get("prefix")))
	if err != nil {
		return kind, p, 0, 0, "", fmt.Sprintf(tr(lang, "set_bad_prefix"), f.Get("prefix"))
	}
	p = p.Masked()
	as, err = parseASText(strings.TrimSpace(f.Get("asn")))
	if err != nil {
		return kind, p, 0, 0, "", fmt.Sprintf(tr(lang, "set_bad_as"), f.Get("asn"))
	}
	cat, _ = strconv.Atoi(f.Get("wcat"))
	if _, ok := d.cfg.CategoryNames[cat]; !ok {
		return kind, p, as, 0, "", fmt.Sprintf(tr(lang, "set_bad_cat"), f.Get("wcat"))
	}
	descr = strings.Join(strings.Fields(f.Get("descr")), " ") // 탭 / 줄바꿈 없앰
	return kind, p, as, cat, descr, ""
}

// renderSettings : 목록 + 양식
func (d *daemon) renderSettings(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	data := map[string]any{"Title": tr(lang, "nav_settings"),
		"Write": d.canWrite(r)}
	if m := q.Get("msg"); m != "" {
		data["Msg"], data["MsgKind"] = m, "info"
		if isFail(lang, m) {
			data["MsgKind"] = "bad"
		}
	}
	if d.dbw() == nil {
		data["Err"] = tr(lang, "set_nodb_page")
		d.render(w, r, "settings", "set", data)
		return
	}
	f, fv := d.settingsFilter(q)
	page, _ := strconv.Atoi(q.Get("p"))
	f.Offset, f.Limit = max(page, 0)*webPage, webPage
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rows, total, err := listWatchRows(ctx, d.dbw().db, f)
	counts, err2 := watchCounts(ctx, d.dbw().db)
	logs, err3 := recentWatchLog(ctx, d.dbw().db, 30)
	if err = firstErr(err, err2, err3); err != nil {
		data["Err"] = "DB : " + err.Error()
		d.render(w, r, "settings", "set", data)
		return
	}
	form := settingsForm{Kind: fv.Get("kind"), Cat: f.Cat}
	if id, err := strconv.ParseUint(q.Get("edit"), 10, 32); err == nil {
		if e, err := watchRowByID(ctx, d.dbw().db, uint32(id)); err == nil {
			form = settingsForm{ID: e.ID, Kind: e.Kind, Prefix: e.Prefix, AS: strconv.FormatUint(uint64(e.AS), 10), Cat: e.Cat, Descr: e.Descr}
		}
	}
	d.mu.Lock()
	names := map[uint32]string{}
	for _, e := range rows {
		names[e.AS] = d.asn.Short(e.AS)
	}
	d.mu.Unlock()
	pages := max(1, (total+webPage-1)/webPage)
	page = min(max(page, 0), pages-1)
	prev, next := "", ""
	if page > 0 {
		prev = "settings?" + settingsQuery(fv, strconv.Itoa(page-1))
	}
	if page < pages-1 {
		next = "settings?" + settingsQuery(fv, strconv.Itoa(page+1))
	}
	data["Rows"], data["Total"], data["Names"], data["Logs"] = rows, total, names, logs
	data["CatRows"], data["RegSum"], data["WhiteSum"] = d.settingsCatRows(counts, lang)
	cn := map[int]string{} // 구분 이름 (그 언어)
	for c := range d.cfg.CategoryNames {
		cn[c] = d.categoryName(c, lang)
	}
	data["CatNames"] = cn
	data["Kind"], data["Cat"], data["V"], data["Q"], data["Form"] = fv.Get("kind"), f.Cat, fv.Get("v"), fv.Get("q"), form
	data["Page"], data["Pages"], data["Prev"], data["Next"] = page+1, pages, prev, next
	data["Self"] = "settings?" + settingsQuery(fv, strconv.Itoa(page))
	d.render(w, r, "settings", "set", data)
}

// settingsCatRow : 구분별 줄 수 (화면 위 표)
type settingsCatRow struct {
	Cat        int
	Name       string
	Reg, White int
}

// settingsCatRows : 설정에 있는 구분 + DB 에만 있는 구분 (이름 없음), 번호 순. 합도
func (d *daemon) settingsCatRows(counts map[string]map[int]int, lang string) ([]settingsCatRow, int, int) {
	seen := map[int]bool{}
	var out []settingsCatRow
	addRow := func(c int) {
		if !seen[c] {
			seen[c] = true
			out = append(out, settingsCatRow{c, d.categoryName(c, lang), counts["reg"][c], counts["white"][c]})
		}
	}
	for _, n := range d.navCategories(lang) {
		addRow(n.Category)
	}
	for _, k := range []string{"reg", "white"} {
		for c := range counts[k] {
			addRow(c)
		}
	}
	slices.SortFunc(out, func(a, b settingsCatRow) int { return cmp.Compare(a.Cat, b.Cat) })
	rs, ws := 0, 0
	for _, r := range out {
		rs, ws = rs+r.Reg, ws+r.White
	}
	return out, rs, ws
}

// settingsFilter : 주소 값 -> 거르기 (+ 정리한 값)
func (d *daemon) settingsFilter(q url.Values) (watchFilter, url.Values) {
	fv := url.Values{}
	f := watchFilter{Kind: "reg"}
	if q.Get("kind") == "white" {
		f.Kind = "white"
	}
	fv.Set("kind", f.Kind)
	if c, err := strconv.Atoi(q.Get("cat")); err == nil && c > 0 {
		f.Cat = c
		fv.Set("cat", strconv.Itoa(c))
	}
	switch q.Get("v") {
	case "4", "6":
		f.Fam, _ = strconv.Atoi(q.Get("v"))
		fv.Set("v", q.Get("v"))
	}
	s := strings.TrimSpace(q.Get("q"))
	if s == "" {
		return f, fv
	}
	fv.Set("q", s)
	if p, err := parseAddrOrPrefix(s); err == nil {
		f.IDs = d.coveringIDs(p, f.Kind)
	} else if as, err := parseASText(s); err == nil {
		f.AS = as
	} else {
		f.Text = s
	}
	return f, fv
}

// parseAddrOrPrefix : "1.2.3.4" (= /32) 또는 "1.2.3.0/24"
func parseAddrOrPrefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

// coveringIDs : 지금 목록에서 p 를 덮는 줄 + p 안의 줄의 번호 (DB 목록이면 Line = id)
func (d *daemon) coveringIDs(p netip.Prefix, kind string) []uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := &d.j.watch.reg
	if kind == "white" {
		t = &d.j.watch.white
	}
	ids := []uint32{}
	t.All(func(q netip.Prefix, e WatchEntry) {
		if q.Overlaps(p) && len(ids) < 1000 {
			ids = append(ids, uint32(e.Line))
		}
	})
	return ids
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
