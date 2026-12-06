// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RPKI Invalid 전체 : 지금 있음 (Held) + invalid (11-27 : known 거르기 없앰)
func TestOldInvalid(t *testing.T) {
	j := testJudge(t)
	j.cfg.KnownHours = 24
	now := hourOf(time.Now())
	j.hist = NewHistory(now - 40*24)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	put := func(p string, origin uint32, hours, held uint16) {
		pf := mustPrefix(p)
		j.hist.See(pf, origin, now)
		id, _ := j.hist.find(pf)
		for i := range j.hist.ents[id].o {
			if o := &j.hist.ents[id].o[i]; o.Origin == origin {
				*o = histOrigin{Origin: origin, First: now - uint32(hours), Last: now, Hours: hours, Held: held}
			}
		}
	}
	put("198.51.100.0/23", 64503, 30, 2) // invalid (origin) : 들어감
	put("198.51.100.0/23", 64502, 30, 2) // valid : 빠짐
	put("198.51.100.0/24", 64502, 50, 1) // invalid (maxLength) : 들어감
	put("198.51.101.0/24", 64509, 3, 1)  // known 미만 : 11-27 부터 들어감 (invalid 전체)
	put("203.0.113.0/24", 64509, 25, 1)  // invalid, 감시 대역 : 들어감
	put("192.0.2.0/24", 64509, 30, 0)    // 지금 없음 : 빠짐
	d.mu.Lock()
	d.scanOldInvalid()
	d.mu.Unlock()
	rows := d.oldInv.Rows
	sortOldInv(rows, "hours")
	var got []string
	for _, r := range rows {
		got = append(got, r.Prefix.String()+" "+r.Kind)
	}
	if s := strings.Join(got, ", "); s != "198.51.100.0/24 invalid-length, 198.51.100.0/23 invalid-as, 203.0.113.0/24 invalid-as, 198.51.101.0/24 invalid-as" {
		t.Fatalf("목록 : %s", s)
	}
	if !rows[2].Watch || rows[0].Watch || rows[0].Peers != 1 || rows[0].VRP != "198.51.100.0/22-23 AS64502" {
		t.Errorf("칸 : %+v", rows)
	}
	h := d.apiHandler()
	get := func(url string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s : %d", url, w.Code)
		}
		return w.Body.String()
	}
	var api struct {
		Total int          `json:"total"`
		Rows  []OldInvalid `json:"rows"`
	}
	if err := json.Unmarshal([]byte(get("/api/old-invalid?s=peers&limit=1")), &api); err != nil || api.Total != 4 || len(api.Rows) != 1 || api.Rows[0].Peers != 2 {
		t.Errorf("api : %+v %v", api, err)
	}
	body := get("/invalid?v=4&s=dur&d=1")
	for _, w := range []string{"ROV Invalid</span><span class=\"pill\">총 4 개</span>", "ROV Invalid IPv4", `<a class="on" href="/invalid?v=4">IPv4</a>`, "ROV Invalid Length", "2 일 02:", "기간 ▼", "REG Mismatch</span>",
		`<td class="n">-</td>`, `<tr class="rx" hidden><td colspan="10">`} {
		if !strings.Contains(body, w) {
			t.Errorf("화면 : %q 없음", w)
		}
	}
	if strings.Contains(body, ">마지막") { // 11-25 : Withdraw 로 오해해 뺀 칸
		t.Errorf("화면 : 마지막 칸이 남음")
	}
	if strings.Contains(body, "<th>점수</th>") || strings.Contains(body, "점수 합계") || strings.Contains(body, `class="rsc"`) { // 11-27 사용자 : 점수 칸 / 합계 줄 / 근거마다 점수 뺌
		t.Errorf("화면 : 점수 칸 / 합계 줄이 남음")
	}
}
