// SPDX-License-Identifier: Apache-2.0

package main

// aspainv.go : 지금 ASPA Invalid 인 경로 표 + 화면 /aspa, /api/aspa-invalid (12-03 사용자, decisions 52)
//
// 지금 경로표 (cur.go) 는 AS_PATH 를 들지 않으므로 (경로 수천만), 봉수대 add 를 판정할 때 ASPA Invalid 인 경로만
// (router, peer, prefix) -> origin + AS_PATH 로 따로 듦 (표본 기준 약 1,200 개, 상한 aspaInvMax).
// 빼는 때 : 같은 peer 의 같은 prefix 가 Invalid 아닌 경로로 바뀜 / del / peer down / router term / 스트림 다시 연결 (hello).
// 해태 ASPA 가 바뀌면 들고 있는 경로만 다시 판정 (Invalid 가 아니게 되면 뺌). Invalid 아니던 경로가 새 ASPA 로
// Invalid 가 되는 것은 그 경로의 다음 update 부터 (AS_PATH 를 들고 있지 않음).
// 판 올리기 때 handover.json 으로 넘김. 메일 / 경보 / DB 기록 없음 (점수 0 = scoreASPA).

import (
	"cmp"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const aspaInvMax = 20000 // (12-03 사용자 : 2 만, 표본 기준 약 7 천 줄)  // 들고 있을 경로 상한 (넘으면 새 것은 안 넣고 셈만)

// aspaRoute : ASPA Invalid 경로 하나
type aspaRoute struct {
	Origin uint32
	Path   string // 봉수대 칸 그대로 (앞 공백)
	Text   string // 근거 글 (aspaText)
	Since  int64  // 이 peer 에서 이 (prefix, origin) 이 ASPA Invalid 로 처음 온 시각 (유닉스 초)
}

// AspaInvalids : 지금 ASPA Invalid 인 경로 (잠금은 부르는 쪽 = daemon.mu). 메서드는 a 가 nil (표 없음) 이면 아무것도 안 함
type AspaInvalids struct {
	routes map[bhRoute]aspaRoute
	Over   int // 상한 때문에 못 넣은 수
}

func NewAspaInvalids() *AspaInvalids { return &AspaInvalids{routes: map[bhRoute]aspaRoute{}} }

// Set : 이 peer 의 prefix 경로가 ASPA Invalid (같은 origin 이 이어지면 처음 시각을 그대로)
func (a *AspaInvalids) Set(router, peer netip.Addr, p netip.Prefix, origin uint32, path, text string, now time.Time) {
	if a == nil {
		return
	}
	k := bhRoute{router, peer, p}
	old, ok := a.routes[k]
	if !ok && len(a.routes) >= aspaInvMax {
		a.Over++
		return
	}
	since := now.Unix()
	if ok && old.Origin == origin {
		since = old.Since
	}
	a.routes[k] = aspaRoute{origin, path, text, since}
}

// Del : 이 peer 의 prefix 경로가 ASPA Invalid 아님 (없으면 아무것도 안 함)
func (a *AspaInvalids) Del(router, peer netip.Addr, p netip.Prefix) {
	if a == nil {
		return
	}
	delete(a.routes, bhRoute{router, peer, p})
}

// PeerDown : 그 peer 의 경로 모두 뺌. peer 가 비면 (zero) 그 router 의 모든 peer
func (a *AspaInvalids) PeerDown(router, peer netip.Addr) {
	if a == nil {
		return
	}
	for k := range a.routes {
		if k.Router == router && (!peer.IsValid() || k.Peer == peer) {
			delete(a.routes, k)
		}
	}
}

// Reset : 스트림 다시 연결 (스냅숏으로 처음부터)
func (a *AspaInvalids) Reset() {
	if a != nil {
		a.routes, a.Over = map[bhRoute]aspaRoute{}, 0
	}
}

// Len : 경로 수
func (a *AspaInvalids) Len() int {
	if a == nil {
		return 0
	}
	return len(a.routes)
}

// Recheck : ASPA 표가 바뀐 뒤 들고 있는 경로를 다시 판정 (Invalid 가 아니면 뺌, 근거 글은 새로). 뺀 수
func (a *AspaInvalids) Recheck(k *RPKI, provs map[uint32]bool) int {
	if a == nil {
		return 0
	}
	n := 0
	for key, r := range a.routes {
		res := k.ValidatePath(r.Path, provs)
		if res.State != AspaInvalid {
			delete(a.routes, key)
			n++
			continue
		}
		r.Text = k.aspaText(r.Path, res)
		a.routes[key] = r
	}
	return n
}

// aspaSaved : 판 올리기 때 넘기는 꼴 (handover.json)
type aspaSaved struct {
	Router string `json:"r"`
	Peer   string `json:"p"`
	Prefix string `json:"x"`
	Origin uint32 `json:"o"`
	Path   string `json:"a"`
	Text   string `json:"t"`
	Since  int64  `json:"s"`
}

// Save : 넘길 목록
func (a *AspaInvalids) Save() []aspaSaved {
	if a == nil {
		return nil
	}
	out := make([]aspaSaved, 0, len(a.routes))
	for k, r := range a.routes {
		out = append(out, aspaSaved{k.Router.String(), k.Peer.String(), k.Prefix.String(), r.Origin, r.Path, r.Text, r.Since})
	}
	return out
}

// Load : 넘겨받은 목록을 넣음 (틀린 줄은 건너뜀). 넣은 수
func (a *AspaInvalids) Load(list []aspaSaved) int {
	n := 0
	for _, s := range list {
		r, err1 := netip.ParseAddr(s.Router)
		p, err2 := netip.ParseAddr(s.Peer)
		x, err3 := netip.ParsePrefix(s.Prefix)
		if err1 != nil || err2 != nil || err3 != nil || len(a.routes) >= aspaInvMax {
			continue
		}
		a.routes[bhRoute{r, p, x}] = aspaRoute{s.Origin, s.Path, s.Text, s.Since}
		n++
	}
	return n
}

// AspaInvRow : 화면 / API 한 줄 = (prefix, origin) 하나 (peer 마다 다른 경로는 가장 먼저 온 것을 예로)
type AspaInvRow struct {
	Prefix  netip.Prefix `json:"prefix"`
	Origin  uint32       `json:"origin"`
	Routers int          `json:"routers"` // 이 경로를 ASPA Invalid 로 가진 서로 다른 router 수
	Peers   int          `json:"peers"`   // 그런 (router, peer) 수
	Path    string       `json:"path"`    // AS_PATH 예 (가장 먼저 온 peer 의 것)
	Text    string       `json:"text"`    // 근거 글 (그 경로의 것)
	Since   int64        `json:"since"`   // 가장 먼저 온 시각 (유닉스 초)
	Name    string       `json:"name"`    // origin AS 짧은 이름
}

// rows : (prefix, origin) 으로 묶음 (잠금 안에서 부름)
func (a *AspaInvalids) rows(names *ASNames) []AspaInvRow {
	type agg struct {
		row     AspaInvRow
		routers map[netip.Addr]bool
	}
	m := map[bhKey]*agg{}
	if a == nil {
		return nil
	}
	for k, r := range a.routes {
		key := bhKey{k.Prefix, r.Origin}
		g := m[key]
		if g == nil {
			g = &agg{row: AspaInvRow{Prefix: k.Prefix, Origin: r.Origin, Since: r.Since, Path: strings.TrimSpace(r.Path), Text: r.Text}, routers: map[netip.Addr]bool{}}
			m[key] = g
		}
		g.routers[k.Router] = true
		g.row.Peers++
		if r.Since < g.row.Since {
			g.row.Since, g.row.Path, g.row.Text = r.Since, strings.TrimSpace(r.Path), r.Text
		}
	}
	out := make([]AspaInvRow, 0, len(m))
	for _, g := range m {
		g.row.Routers = len(g.routers)
		g.row.Name = names.Short(g.row.Origin)
		out = append(out, g.row)
	}
	return out
}

// sortAspaInvBy : 화면 정렬 열쇠 (susHeads : prefix / origin / peers / first / dur), 같으면 prefix, origin
func sortAspaInvBy(rows []AspaInvRow, key string, desc bool) {
	slices.SortFunc(rows, func(a, b AspaInvRow) int {
		pfx := cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()), cmp.Compare(a.Origin, b.Origin))
		c := 0
		switch key {
		case "prefix":
			c = pfx
		case "origin":
			c = cmp.Compare(a.Origin, b.Origin)
		case "peers":
			c = cmp.Compare(a.Peers, b.Peers)
		case "dur":
			c = cmp.Compare(b.Since, a.Since)
		default: // first
			c = cmp.Compare(a.Since, b.Since)
		}
		if desc {
			c = -c
		}
		return cmp.Or(c, pfx)
	})
}

// aspaInvNow : 지금 목록 (묶음)
func (d *daemon) aspaInvNow() []AspaInvRow {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.aspaInv.rows(d.asn)
}

// webAspa : GET /aspa?v=4|6|all&as=N&s=..&d=1&p=N = ASPA Invalid (/invalid 와 같은 꼴의 표)
func (d *daemon) webAspa(w http.ResponseWriter, r *http.Request) {
	q, lang := r.URL.Query(), d.lang(r)
	fam, ver, vs := verParam(q)
	as, asErr := parseASText(q.Get("as"))
	byAS := q.Get("as") != "" && asErr == nil
	sortKey, desc := q.Get("s"), q.Get("d") == "1"
	if _, ok := susSorts[sortKey]; !ok {
		sortKey, desc = "first", true // 최근에 생긴 것부터
	}
	var rows []AspaInvRow
	for _, o := range d.aspaInvNow() {
		if famOK(o.Prefix, fam) && (!byAS || o.Origin == as) {
			rows = append(rows, o)
		}
	}
	sortAspaInvBy(rows, sortKey, desc)
	filt := "/aspa?v=" + vs
	if byAS {
		filt += "&as=" + strconv.FormatUint(uint64(as), 10)
	}
	base := filt + "&s=" + sortKey + "&d=" + map[bool]string{false: "0", true: "1"}[desc]
	d.mu.Lock()
	over := 0
	if d.aspaInv != nil {
		over = d.aspaInv.Over
	}
	d.mu.Unlock()
	t := susTable{Title: "ASPA Invalid", Icon: "shield", Kind: "white", PKey: "p", Heads: headsOf(susHeads, susSorts, filt, sortKey, desc),
		Aspa: true, OldOver: over}
	from, to := t.susPage(len(rows), q.Get("p"), base, "", "wp")
	for _, o := range rows[from:to] {
		t.Rows = append(t.Rows, d.aspaSusRow(o, lang)) // 잠금 밖 (checkOne 이 mu 를 잡음)
	}
	title, filter := "ASPA Invalid "+ver, ""
	if byAS {
		filter = asText(as) + " (origin)"
		title += " " + asText(as)
	}
	d.render(w, r, "invalid", "aspa-"+vs, map[string]any{"Title": title, "V": vs, "Base": "/aspa", "Filter": filter, "Tables": []susTable{t}})
}

// aspaSusRow : 한 줄 -> 표 줄. 근거 = 경로 조회 (checkOne : BGP / ROV / IRR) + 이 경로의 ASPA 근거 글
func (d *daemon) aspaSusRow(o AspaInvRow, lang string) susRow {
	v, rs := d.checkOne(o.Prefix, o.Origin)
	reasons := make([]string, 0, len(rs)+1)
	for _, x := range rs {
		reasons = append(reasons, x.Text)
	}
	reasons = append(reasons, o.Text)
	rscore := strings.TrimSpace(scoreText(rs) + " " + strconv.Itoa(scoreASPA[AspaInvalid]))
	return susRow{Prefix: o.Prefix.String(), Origin: asText(o.Origin), OriginName: o.Name, OriginNum: o.Origin, Score: v.Score, Level: v.Level(),
		Routers: strconv.Itoa(o.Routers), Peers: o.Peers, Path: o.Path, First: time.Unix(o.Since, 0).Format("2006-01-02 15:04"),
		Dur: durSpan(time.Since(time.Unix(o.Since, 0)), lang), Reasons: reasons, RScore: rscore}
}

// apiAspaInvalid : GET /api/aspa-invalid?limit=N (최근에 생긴 것부터)
func (d *daemon) apiAspaInvalid(w http.ResponseWriter, r *http.Request) {
	limit := 1000
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > aspaInvMax {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit = 1 ~ 20000"})
			return
		}
		limit = n
	}
	rows := d.aspaInvNow()
	sortAspaInvBy(rows, "first", true)
	d.mu.Lock()
	over := 0
	if d.aspaInv != nil {
		over = d.aspaInv.Over
	}
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"total": len(rows), "over": over, "rows": rows[:min(limit, len(rows))]})
}
