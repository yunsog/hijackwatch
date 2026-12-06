// SPDX-License-Identifier: Apache-2.0

package main

// api.go : JSON API (상주 모드, 설정 [http] listen / allow). 읽기만.
//
//   GET /api/status                          상태 (feed, 스냅숏, 셈, RPKI / IRR / 감시 목록 시각)
//   GET /api/events?watch=1&level=high&limit=N  열린 의심 건 (점수 높은 순, 기본 1000 개, 최대 100000)
//   GET /api/suspects?watch=0|1&level=high&limit=N  열린 건을 (prefix, origin) 으로 묶은 것 (점수, peer 수 순, 기본 1000 개)
//   GET /api/check?prefix=P&origin=AS        경로 (P, origin) 를 지금 표로 판정 (AS_PATH = origin 하나로 봄)
//   GET /api/old-invalid?s=new|hours|peers|prefix&limit=N  오래된 RPKI Invalid (지금 테이블, 오래 있던 경로, 시마다 만듦)
//   GET /api/aspa-invalid?limit=N  지금 ASPA Invalid 인 경로 ((prefix, origin) 묶음, 최근 것부터, aspainv.go)
// 허용 주소 밖이면 403. 로그인을 쓰면 Viewer / Admin 만 (auth.go). 응답은 JSON (오류는 {"error": "..."}).

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const apiMaxLimit = 100000

// apiHandler : 경로 표
func (d *daemon) apiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", d.apiStatus)
	mux.HandleFunc("GET /api/events", d.apiEvents)
	mux.HandleFunc("GET /api/suspects", d.apiSuspects)
	mux.HandleFunc("GET /api/check", d.apiCheck)
	mux.HandleFunc("GET /api/aspa-invalid", d.apiAspaInvalid)
	mux.HandleFunc("GET /api/old-invalid", d.apiOldInvalid)
	d.webRoutes(mux)
	return d.allowOnly(d.authOnly(mux))
}

// allowOnly : 허용 주소만 (설정이 비면 127.0.0.1 / ::1)
func (d *daemon) allowOnly(h http.Handler) http.Handler {
	allow := d.cfg.HTTPAllow
	if len(allow) == 0 {
		allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		a, err := netip.ParseAddr(host)
		if err == nil {
			a = a.Unmap()
			for _, p := range allow {
				if p.Contains(a) {
					h.ServeHTTP(w, r)
					return
				}
			}
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed"})
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	enc.Encode(v)
}

// jsonLine : 기록 파일 한 줄 {"t": t, ...건}
func jsonLine(t string, e *Event) ([]byte, error) {
	b, err := json.Marshal(struct {
		T    string    `json:"t"`
		Time time.Time `json:"time"`
		*Event
	}{t, time.Now(), e})
	return append(b, '\n'), err
}

// apiStatus : 상태 + 표 크기
func (d *daemon) apiStatus(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	st := d.statNow()
	open := d.es.Len()
	nv, na := d.j.rpki.Counts()
	nr, nw := d.j.watch.Counts()
	hp, hs := 0, ""
	if d.j.hist != nil {
		hp, hs = d.j.hist.Len(), hourStr(d.j.hist.Since)
	}
	cp, cr := 0, 0
	if d.cur != nil {
		cp, cr = d.cur.Peers(), d.cur.Routes
	}
	var ni int
	if d.j.irr != nil {
		ni = d.j.irr.Len()
	}
	var dbs *dbStat
	if d.dbw() != nil {
		s := d.dbw().Stat()
		dbs = &s
	}
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, struct {
		daemonStat
		Open      int     `json:"open"`
		VRPs      int     `json:"vrps"`
		ASPAs     int     `json:"aspas"`
		IRRRoutes int     `json:"irr_routes"`
		WatchReg  int     `json:"watch_reg"`
		WatchWhit int     `json:"watch_white"`
		HistPfx   int     `json:"hist_prefixes"`
		HistSince string  `json:"hist_since"`
		CurPeers  int     `json:"cur_peers"`    // 지금 경로표 : peer 수
		CurRoutes int     `json:"cur_routes"`   // 지금 경로표 : 판정한 경로 수
		DB        *dbStat `json:"db,omitempty"` // 의심 건 이력 DB (없으면 안 씀)
	}{st, open, nv, na, ni, nr, nw, hp, hs, cp, cr, dbs})
}

// apiEvents : 열린 의심 건 (거르기 : watch=1 = 감시 대역만, level = high / mid / low)
func (d *daemon) apiEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 1000
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > apiMaxLimit {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit = 1 ~ 100000"})
			return
		}
		limit = n
	}
	watchOnly, level := q.Get("watch") == "1", q.Get("level")
	d.mu.Lock()
	all := d.es.Open()
	out := make([]Event, 0, min(limit, len(all)))
	for _, e := range all {
		if len(out) >= limit {
			break
		}
		if (watchOnly && !e.Watch) || (level != "" && e.Level != level) {
			continue
		}
		out = append(out, *e) // 복사 (잠금을 푼 뒤 main 이 고칠 수 있음)
	}
	total := len(all)
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"total_open": total, "events": out})
}

// apiSuspects : (prefix, origin) 묶음 (거르기 : watch=1 감시 대역만 / watch=0 감시 밖만, level, limit)
func (d *daemon) apiSuspects(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 1000
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > apiMaxLimit {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit = 1 ~ 100000"})
			return
		}
		limit = n
	}
	watch, level := q.Get("watch"), q.Get("level")
	d.mu.Lock()
	all := d.es.Suspects()
	d.mu.Unlock() // 묶음은 새로 만든 것 (근거 글은 바뀌지 않는 공유 글) = 잠금 밖에서 써도 됨
	out := make([]*Suspect, 0, min(limit, len(all)))
	for _, s := range all {
		if len(out) >= limit {
			break
		}
		if (watch == "1" && !s.Watch) || (watch == "0" && s.Watch) || (level != "" && s.Level != level) {
			continue
		}
		out = append(out, s)
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(all), "suspects": out})
}

// apiCheck : (prefix, origin) 하나를 지금 표로 판정
func (d *daemon) apiCheck(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err1 := netip.ParsePrefix(q.Get("prefix"))
	as, err2 := parseASText(q.Get("origin"))
	if err1 != nil || err2 != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "prefix=1.2.3.0/24&origin=AS64500"})
		return
	}
	p = p.Masked()
	v, reasons := d.checkOne(p, as)
	writeJSON(w, http.StatusOK, map[string]any{
		"prefix": p.String(), "origin": as, "score": v.Score, "level": v.Level(),
		"rpki": rovName[v.ROV], "irr": v.IRR, "watch": v.Watch != nil, "white": v.White != nil, "reasons": reasons,
	})
}

// checkOne : 경로 (p, origin) 하나를 지금 표로 판정 (AS_PATH = origin 하나). 근거는 복사본 (API / 웹 같이 씀)
func (d *daemon) checkOne(p netip.Prefix, as uint32) (Verdict, []Reason) {
	rt := Route{Add: true, Prefix: p, Origin: as, OriginOK: true, Path: " " + strconv.FormatUint(uint64(as), 10), PathLen: 1}
	d.mu.Lock()
	v := d.j.check(&rt, true) // 하나 조회는 의심 아니어도 근거 글까지 (오래된 Invalid 줄도 근거 글이 보이게)
	d.mu.Unlock()
	reasons := make([]Reason, 0, len(v.Reasons))
	for _, x := range v.Reasons { // 실제 AS_PATH 가 없어 (origin 하나로 만든 경로) ASPA 는 뺌 (12-03)
		if strings.HasPrefix(x.Code, "aspa-") {
			v.Score -= x.Score
			continue
		}
		reasons = append(reasons, x)
	}
	v.ASPA = AspaNone
	return v, reasons
}
