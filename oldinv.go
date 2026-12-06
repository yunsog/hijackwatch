// SPDX-License-Identifier: Apache-2.0

package main

// oldinv.go : RPKI Invalid 전체 = 지금 BGP 테이블에 있는 경로 중 RPKI invalid 인 것 모두 (11-27 사용자 : 있던 시간 / 의심 건 여부와 상관없이).
//
// 처음 (11-25) 에는 오래 있던 (bgp-known) invalid 만 = 점수가 낮아 의심 건이 안 되는 것을 보려고 만들었음 (/suspects 아래 표).
// 11-27 사용자 : 따로 화면 /invalid ("RPKI Invalid", 왼쪽 메뉴 분석) 로 옮기고 invalid 모두. /api/old-invalid 도 같은 목록.
// 시마다 이력 (hist.go) 전체를 훑어 만듦 (훑기는 mu 안 = RPKI 표가 main 에서 바뀌므로, 경로 약 130 만 개 = 1 ~ 3 초). 메일 / 경보 / DB 기록 없음.

import (
	"cmp"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

const oldInvMax = 200000 // 목록 상한 (넘으면 셈만)

// OldInvalid : 목록 한 줄 ((prefix, origin) 하나)
type OldInvalid struct {
	Prefix netip.Prefix `json:"prefix"`
	Origin uint32       `json:"origin"`
	Kind   string       `json:"rpki"`  // invalid-as / invalid-length
	VRP    string       `json:"vrp"`   // 덮는 VRP (앞 5 개)
	Peers  int          `json:"peers"` // 지금 이 경로를 가진 (router, peer) 수
	First  string       `json:"first"` // 이번에 있기 시작한 시각 (이 서버 시각, "2006-01-02 15:04")
	Since  int64        `json:"since"` // First 의 유닉스 초 (지속 = 지금 - Since)
	Last   string       `json:"last"`  // 마지막으로 있던 시 (시 단위 = "15:00")
	Hours  int          `json:"hours"` // 있던 시 수
	Watch  bool         `json:"watch"` // 집중 감시 대역 안 (그쪽은 경보로도 나옴)
	Name   string       `json:"name"`  // origin AS 짧은 이름
}

// oldInvList : 마지막으로 만든 목록 (mu 안에서 읽고 씀)
type oldInvList struct {
	Rows []OldInvalid
	Over int           // 상한 때문에 빠진 수
	At   time.Time     // 만든 시각 (zero = 아직)
	Took time.Duration // 걸린 시간
}

// scanOldInvalid : 이력 전체를 훑어 목록을 새로 만듦. mu 를 잡고 부름
func (d *daemon) scanOldInvalid() {
	j := d.j
	if j.hist == nil || j.rpki == nil {
		return
	}
	t0 := time.Now()
	l := oldInvList{}
	for _, e := range j.hist.ents {
		if !e.used {
			continue
		}
		var p netip.Prefix // 필요할 때만 만듦
		for _, o := range e.o {
			if o.First == 0 || o.Held == 0 { // 지금 테이블에 있는 것 모두 (11-27 : known 거르기 없앰)
				continue
			}
			if !p.IsValid() {
				p = keyPrefix(int(e.f), int(e.k.bits), e.k.a)
			}
			if st, _ := j.rpki.Validate(p, o.Origin, true, false); st != RovInvalidAS && st != RovInvalidLen {
				continue
			}
			if len(l.Rows) >= oldInvMax {
				l.Over++
				continue
			}
			l.Rows = append(l.Rows, d.oldInvRow(p, o))
		}
	}
	l.At, l.Took = time.Now(), time.Since(t0)
	d.oldInv = l
}

// oldInvRow : 목록 한 줄 (VRP 근거는 invalid 인 것만 다시 찾음)
func (d *daemon) oldInvRow(p netip.Prefix, o histOrigin) OldInvalid {
	st, hits := d.j.rpki.Validate(p, o.Origin, true, true)
	kind := "invalid-as"
	if st == RovInvalidLen {
		kind = "invalid-length"
	}
	watch := false
	if d.j.watch != nil {
		_, watch = d.j.watch.Best(p)
	}
	return OldInvalid{Prefix: p, Origin: o.Origin, Kind: kind, VRP: hitList(hits), Peers: int(o.Held),
		First: secStr(o.firstAt()), Since: int64(o.firstAt()), Last: hourStr(o.Last), Hours: int(o.Hours), Watch: watch, Name: d.asn.Short(o.Origin)}
}

// sortOldInv : API 의 s = hours (오래 있던 순) / peers (보인 peer 많은 순) / prefix, 그 밖 = new (최근에 생긴 순)
func sortOldInv(rows []OldInvalid, s string) {
	switch s {
	case "hours":
		sortOldInvBy(rows, "dur", true)
	case "peers":
		sortOldInvBy(rows, "peers", true)
	case "prefix":
		sortOldInvBy(rows, "prefix", false)
	default:
		sortOldInvBy(rows, "first", true)
	}
}

// sortOldInvBy : 화면 정렬 열쇠 (web.go susHeads : prefix / origin / peers / first / dur) 로 정렬.
// 같으면 prefix, origin 오름차순 (페이지가 바뀌어도 줄이 섞이지 않게)
func sortOldInvBy(rows []OldInvalid, key string, desc bool) {
	slices.SortFunc(rows, func(a, b OldInvalid) int {
		pfx := cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()), cmp.Compare(a.Origin, b.Origin))
		c := 0
		switch key {
		case "prefix":
			c = pfx
		case "origin":
			c = cmp.Compare(a.Origin, b.Origin)
		case "peers":
			c = cmp.Compare(a.Peers, b.Peers)
		case "dur": // 지속 = 지금 - 처음 본 시각 (11-27 : 분까지)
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

// oldInvNow : 지금 목록 (아직 없으면 = 시작 / 판 올리기 뒤 첫 시 전, 스냅숏이 끝났을 때 한 번 만듦).
// Rows 는 훑을 때마다 새 슬라이스 = 잠금 밖에서 읽어도 됨 (정렬은 복사해서)
func (d *daemon) oldInvNow() oldInvList {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.oldInv.At.IsZero() && !d.st.Snapshot && !d.st.SnapshotEnd.IsZero() {
		d.scanOldInvalid()
	}
	return d.oldInv
}

// apiOldInvalid : GET /api/old-invalid?s=new|hours|peers|prefix&limit=N
func (d *daemon) apiOldInvalid(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 1000
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > oldInvMax {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit = 1 ~ 200000"})
			return
		}
		limit = n
	}
	l := d.oldInvNow()
	rows := slices.Clone(l.Rows)
	sortOldInv(rows, q.Get("s"))
	writeJSON(w, http.StatusOK, map[string]any{"total": len(rows), "over": l.Over, "at": l.At, "known_hours": d.cfg.KnownHours,
		"rows": rows[:min(limit, len(rows))]})
}
