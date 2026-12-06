// SPDX-License-Identifier: Apache-2.0

package main

// rpki_test.go : 해태 변경분 반영 시험

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestRPKIUpdate(t *testing.T) {
	k := testRPKI(t) // session 1, serial 2
	d, err := decodeJSONDelta(strings.NewReader(`{"reset":false,"session":"1","serial":3,"fromSerial":2,
"announced":[{"type":"routeOrigin","asn":"AS64509","prefix":"203.0.113.0/24","maxLength":24},
 {"type":"aspa","customer":"AS64501","providers":["AS64503"]}],
"withdrawn":[{"type":"routeOrigin","asn":"AS64501","prefix":"203.0.113.0/24","maxLength":24}]}`))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := k.Update(d)
	if err != nil || k2 != k || k.Serial != 3 {
		t.Fatalf("변경분 : %v serial %d", err, k.Serial)
	}
	p := mustPrefix("203.0.113.0/24")
	if s, _ := k.Validate(p, 64509, true, false); s != RovValid {
		t.Errorf("더한 VRP : %s", rovName[s])
	}
	if s, _ := k.Validate(p, 64501, true, false); s != RovInvalidAS {
		t.Errorf("지운 VRP : %s", rovName[s])
	}
	if ps := k.aspa[64501]; len(ps) != 1 || ps[0] != 64503 {
		t.Errorf("ASPA 바꿈 : %v", ps)
	}
	// 규격 5.3 : AS0 와 다른 AS 가 같이 있으면 AS0 를 뺌, AS0 만 있으면 그대로
	for _, c := range []struct {
		providers string
		want      []uint32
	}{{`"AS0","AS64503","AS64504"`, []uint32{64503, 64504}}, {`"AS0"`, []uint32{0}}, {`"AS64503","AS0"`, []uint32{64503}}} {
		it := &jsonItem{Type: "aspa", Customer: "AS64520"}
		if err := json.Unmarshal([]byte("["+c.providers+"]"), &it.Providers); err != nil {
			t.Fatal(err)
		}
		if err := k.addItem(it); err != nil || !slices.Equal(k.aspa[64520], c.want) {
			t.Errorf("AS0 %s : %v (기대 %v) %v", c.providers, k.aspa[64520], c.want, err)
		}
	}
	// 다음이 아닌 변경분은 거부 (표 그대로)
	d.FromSerial = 7
	if _, err := k.Update(d); err == nil || k.Serial != 3 {
		t.Error("serial 이 안 맞는데 반영함")
	}
	// 한 번에 너무 많이 지우면 거부 (큰 표에서만)
	if !tooManyWithdrawn(400000, 1000000) || tooManyWithdrawn(200000, 1000000) || tooManyWithdrawn(2, 3) {
		t.Error("tooManyWithdrawn")
	}
}

// TestRPKIDeltaLive : 저장한 전체 + 해태 변경분 = 지금 해태 전체 인지 (HJW_HAETAE=http://주소:5002/json-delta, HJW_RPKI_FILE=저장한 전체)
func TestRPKIDeltaLive(t *testing.T) {
	url, file := os.Getenv("HJW_HAETAE"), os.Getenv("HJW_RPKI_FILE")
	if url == "" || file == "" {
		t.Skip("HJW_HAETAE / HJW_RPKI_FILE 없음")
	}
	k, err := loadRPKI("", file)
	if err != nil {
		t.Fatal(err)
	}
	from := k.Serial
	d, err := fetchJSONDelta(url, k)
	if err != nil {
		t.Fatal(err)
	}
	if d.Reset {
		t.Skip("저장한 serial 이 해태 기록 밖 (전체가 옴)")
	}
	if k, err = k.Update(d); err != nil {
		t.Fatal(err)
	}
	full, err := fetchJSONDelta(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if full.Serial != k.Serial {
		t.Skipf("그 사이 serial 이 바뀜 (%d / %d)", full.Serial, k.Serial)
	}
	want, _ := newRPKI(full)
	a, b := vrpList(k), vrpList(want)
	if len(a) != len(b) || strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("VRP 다름 : 변경분 반영 %d 개, 전체 %d 개", len(a), len(b))
	}
	t.Logf("serial %d -> %d (더함 %d, 지움 %d), VRP %d 개 같음", from, k.Serial, len(d.Announced), len(d.Withdrawn), len(a))
}

// vrpList : 표의 VRP 를 정렬한 글자 목록
func vrpList(k *RPKI) []string {
	var out []string
	k.vrps.All(func(p netip.Prefix, v VRP) { out = append(out, VRPHit{p, v}.String()) })
	sort.Strings(out)
	return out
}
