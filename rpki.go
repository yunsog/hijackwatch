// SPDX-License-Identifier: Apache-2.0

package main

// rpki.go : 해태 /json-delta (VRP + ASPA) 를 메모리 표로, RFC 6811 경로 판정
//
// 해태 docs/api.md 3.4 : {"reset":true,"session":"57885","serial":3480,"announced":[
//   {"type":"routeOrigin","asn":"AS13335","prefix":"1.0.0.0/24","maxLength":24},
//   {"type":"aspa","customer":"AS43","providers":["AS293"]}, {"type":"routerKey",...} ], "withdrawn":[...]}
// 처음은 전체 (reset), 그 뒤는 ?session=S&serial=N 으로 변경분 (Update). 기록 밖이면 해태가 전체를 다시 줌.
// 경로마다 해태 API 를 부르지 않음 (평소 분당 5 만, RIB 다시 받기 초당 5 만 줄).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

const (
	maxVRP           = 20000000 // VRP 수 상한 (지금 약 104 만)
	maxWithdrawRatio = 0.3      // 변경분 하나가 VRP 의 이 비율 넘게 지우면 반영 안 함 (해태 쪽 사고 대비)
	withdrawGuardMin = 10000    // 지우는 수가 이보다 많을 때만 위 비율을 봄
)

type VRP struct {
	AS     uint32
	MaxLen uint8
}

// RPKI 상태 (RFC 6811 2 장)
const (
	RovNotFound   = iota // 덮는 VRP 없음
	RovValid             // origin 과 길이가 맞는 VRP 있음
	RovInvalidAS         // 덮는 VRP 는 있는데 origin 이 다름
	RovInvalidLen        // origin 은 맞는데 maxLength 보다 김 (하위 prefix)
)

var rovName = [...]string{"not-found", "valid", "invalid-as", "invalid-length"}

type RPKI struct {
	vrps    PfxTable[VRP]
	aspa    map[uint32][]uint32 // customer -> providers (ASPA 판정은 4 단계)
	Session string
	Serial  int64
	Bad     int // 해석 못한 항목 (버림)
}

// jsonDelta / jsonItem : /json-delta 응답 모양
type jsonDelta struct {
	Reset      bool       `json:"reset"`
	Session    string     `json:"session"`
	Serial     int64      `json:"serial"`
	FromSerial int64      `json:"fromSerial"` // 변경분만 : 이 serial 다음부터
	Announced  []jsonItem `json:"announced"`
	Withdrawn  []jsonItem `json:"withdrawn"`
}

type jsonItem struct {
	Type      string   `json:"type"`
	ASN       string   `json:"asn"`
	Prefix    string   `json:"prefix"`
	MaxLength int      `json:"maxLength"`
	Customer  string   `json:"customer"`
	Providers []string `json:"providers"`
}

// LoadJSONDelta : 전체 (reset = true) 응답을 읽어 새 표를 만듦
func LoadJSONDelta(r io.Reader) (*RPKI, error) {
	d, err := decodeJSONDelta(r)
	if err != nil {
		return nil, err
	}
	return newRPKI(d)
}

// decodeJSONDelta : 응답 하나를 읽음 (항목 수 상한)
func decodeJSONDelta(r io.Reader) (*jsonDelta, error) {
	var d jsonDelta
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, fmt.Errorf("json-delta : %w", err)
	}
	if len(d.Announced)+len(d.Withdrawn) > maxVRP {
		return nil, fmt.Errorf("json-delta : %d entries, limit %d", len(d.Announced)+len(d.Withdrawn), maxVRP)
	}
	return &d, nil
}

// newRPKI : 전체 응답 -> 새 표
func newRPKI(d *jsonDelta) (*RPKI, error) {
	if !d.Reset {
		return nil, errors.New("json-delta : not a full (reset) copy")
	}
	k := &RPKI{aspa: make(map[uint32][]uint32), Session: d.Session, Serial: d.Serial}
	for i := range d.Announced {
		if err := k.addItem(&d.Announced[i]); err != nil {
			k.Bad++
		}
	}
	return k, nil
}

// Update : 해태 응답 하나를 반영. 전체 (reset) 면 새 표를 돌려줌, 변경분이면 이 표를 고쳐 그대로 돌려줌.
// 변경분이 이 표의 다음이 아니거나 (session / serial), 한 번에 VRP 의 maxWithdrawRatio 넘게 지우면 오류 (표는 그대로).
// 판정과 같은 goroutine 에서 불러야 함 (표를 잠그지 않음)
func (k *RPKI) Update(d *jsonDelta) (*RPKI, error) {
	if d.Reset {
		return newRPKI(d)
	}
	if d.Session != k.Session || d.FromSerial != k.Serial {
		return k, fmt.Errorf("json-delta : delta starts from %s/%d, table is %s/%d", d.Session, d.FromSerial, k.Session, k.Serial)
	}
	if tooManyWithdrawn(len(d.Withdrawn), k.vrps.Len()) {
		return k, fmt.Errorf("json-delta : %d removed at once (VRP %d) : not applied", len(d.Withdrawn), k.vrps.Len())
	}
	for i := range d.Withdrawn {
		if !k.removeItem(&d.Withdrawn[i]) {
			k.Bad++
		}
	}
	for i := range d.Announced {
		if err := k.addItem(&d.Announced[i]); err != nil {
			k.Bad++
		}
	}
	k.Serial = d.Serial
	return k, nil
}

// tooManyWithdrawn : 변경분 하나가 지우는 수가 이상하게 많은지 (작은 표에서는 보지 않음)
func tooManyWithdrawn(n, total int) bool {
	return n > withdrawGuardMin && float64(n) > float64(total)*maxWithdrawRatio
}

// removeItem : 철회 항목 하나 (routeOrigin = 같은 AS + maxLength 인 VRP 하나, aspa = 그 customer). 없으면 false
func (k *RPKI) removeItem(it *jsonItem) bool {
	switch it.Type {
	case "routeOrigin":
		as, err1 := parseASText(it.ASN)
		p, err2 := netip.ParsePrefix(it.Prefix)
		if err1 != nil || err2 != nil {
			return false
		}
		return k.vrps.Remove(p, func(v VRP) bool { return v.AS == as && int(v.MaxLen) == it.MaxLength })
	case "aspa":
		c, err := parseASText(it.Customer)
		if _, ok := k.aspa[c]; err != nil || !ok {
			return false
		}
		delete(k.aspa, c)
	}
	return true
}

// addItem : 항목 하나를 표에 (routeOrigin = VRP, aspa = ASPA, 나머지 무시)
func (k *RPKI) addItem(it *jsonItem) error {
	switch it.Type {
	case "routeOrigin":
		as, err := parseASText(it.ASN)
		if err != nil {
			return err
		}
		p, err := netip.ParsePrefix(it.Prefix)
		if err != nil {
			return err
		}
		if it.MaxLength < p.Bits() || it.MaxLength > p.Addr().BitLen() {
			return errors.New("maxLength out of range")
		}
		k.vrps.Add(p, VRP{AS: as, MaxLen: uint8(it.MaxLength)})
	case "aspa":
		c, err := parseASText(it.Customer)
		if err != nil {
			return err
		}
		var ps []uint32
		for _, s := range it.Providers {
			if p, err := parseASText(s); err == nil {
				ps = append(ps, p)
			}
		}
		if len(ps) > 1 { // 규격 -32 5.3 : AS0 와 다른 AS 가 같이 있으면 AS0 를 뺌 (AS0 만 있으면 "제공자 없음" 으로 둠)
			ps = slices.DeleteFunc(ps, func(p uint32) bool { return p == 0 })
		}
		k.aspa[c] = ps // 같은 customer 가 다시 오면 (변경분) 바꿈
	}
	return nil
}

// parseASText : "AS13335" -> 13335
func parseASText(s string) (uint32, error) {
	return parseAS(strings.TrimPrefix(s, "AS"))
}

// Counts : (VRP 수, ASPA customer 수)
func (k *RPKI) Counts() (int, int) { return k.vrps.Len(), len(k.aspa) }

// Validate : RFC 6811 판정. originOK = false (AS 둘 이상인 AS_SET = NONE) 면 어떤 VRP 와도 맞지 않음.
// withHits = true 면 근거 VRP 목록도 (할당이 생기므로 근거 글이 필요할 때만)
// 근거로 보일 VRP 목록도 돌려줌 (덮는 VRP 모두, 짧은 것부터)
func (k *RPKI) Validate(p netip.Prefix, origin uint32, originOK, withHits bool) (int, []VRPHit) {
	var hits []VRPHit
	state, asMatch, covered := RovNotFound, false, false
	k.vrps.Covering(p, func(q netip.Prefix, v VRP) bool {
		covered = true
		if withHits {
			hits = append(hits, VRPHit{q, v})
		}
		if originOK && v.AS != 0 && v.AS == origin {
			asMatch = true
			if p.Bits() <= int(v.MaxLen) {
				state = RovValid
			}
		}
		return true
	})
	switch {
	case state == RovValid:
	case !covered:
		state = RovNotFound
	case asMatch:
		state = RovInvalidLen
	default:
		state = RovInvalidAS
	}
	return state, hits
}

// VRPHit : 판정 근거 VRP 하나
type VRPHit struct {
	Prefix netip.Prefix
	VRP
}

func (h VRPHit) String() string {
	return fmt.Sprintf("%v-%d AS%d", h.Prefix, h.MaxLen, h.AS)
}
