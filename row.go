// SPDX-License-Identifier: Apache-2.0

package main

// row.go : 봉수대 openbmp 줄 (탭 구분) 해석
//
// 명세 = 봉수대 (Bongsudae) docs/kafka.md :
//   unicast_prefix 32 칸 (3 장), peer 31 칸 (4 장), router 12 칸 (5 장).
// 판정에 쓰는 칸만 꺼냄. 이상한 줄은 오류로 돌려주고 (그 줄만 버림) 다음 줄로.

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxLine   = 64 << 10 // 줄 하나 최대 바이트 (AS_PATH / community 가 아주 길어도 이 안)
	maxFields = 64       // 칸 수 상한 (명세 최대 43 칸)
)

// Route : unicast_prefix 줄 하나
type Route struct {
	Add      bool         // true = add (알림), false = del (철회)
	Router   netip.Addr   // 4 router_ip
	PeerIP   netip.Addr   // 7 peer_ip (Loc-RIB 는 0.0.0.0)
	PeerAS   uint32       // 8 peer_asn
	Time     string       // 9 timestamp (UTC 글자 그대로)
	Prefix   netip.Prefix // 10 / 11
	Path     string       // 14 as_path (앞 공백 그대로, del 은 빈칸)
	PathLen  int          // 15 as_path_count
	Origin   uint32       // 16 origin_as. AS_SET 이면 묶음의 마지막 AS (기존 hijack.mon 과 같음)
	OriginOK bool         // origin 을 AS 하나로 정할 수 있음 (AS 둘 이상인 AS_SET = false, RFC 6811 의 NONE)
	Comms    string       // 21 community_list (공백 구분)
}

// PeerEvent : peer 줄 (up / down)
type PeerEvent struct {
	Up     bool
	Router netip.Addr // 6 router_ip
	PeerIP netip.Addr // 9 remote_ip
	PeerAS uint32     // 8 remote_asn
	Time   string     // 7 timestamp
}

// RouterEvent : router 줄 (init / term)
type RouterEvent struct {
	Init   bool
	Router netip.Addr // 4 ip
	Name   string     // 2 name
	Time   string     // 10 timestamp
}

var errShort = errors.New("too few fields")

// splitTab : 줄을 탭으로 나눔. buf 를 다시 써서 할당을 줄임. 칸이 maxFields 를 넘으면 오류
func splitTab(line string, buf []string) ([]string, error) {
	f := buf[:0]
	for {
		i := strings.IndexByte(line, '\t')
		if i < 0 {
			f = append(f, line)
			return f, nil
		}
		if len(f) >= maxFields {
			return nil, errors.New("too many fields")
		}
		f = append(f, line[:i])
		line = line[i+1:]
	}
}

// parseAS : "64500" -> 64500 (32 비트 AS)
func parseAS(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err
}

// parseOrigin : origin_as 칸. 숫자면 그 AS, "{a,b}" (AS_SET) 면 마지막 AS + ok = false, 빈칸 = 0
func parseOrigin(s string) (as uint32, ok bool, err error) {
	if s == "" {
		return 0, false, nil
	}
	if s[0] != '{' {
		as, err = parseAS(s)
		return as, err == nil, err
	}
	in := strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	if i := strings.LastIndexByte(in, ','); i >= 0 {
		in = in[i+1:]
	}
	as, err = parseAS(in)
	return as, false, err
}

// ParseRoute : unicast_prefix 줄 하나 -> Route
func ParseRoute(line string, buf []string) (Route, error) {
	var r Route
	if len(line) > maxLine {
		return r, errors.New("line too long")
	}
	f, err := splitTab(line, buf)
	if err != nil {
		return r, err
	}
	if len(f) < 32 {
		return r, errShort
	}
	switch f[0] {
	case "add":
		r.Add = true
	case "del":
	default:
		return r, errors.New("action is not add / del : " + f[0])
	}
	if r.Router, err = netip.ParseAddr(f[4]); err != nil {
		return r, err
	}
	if r.PeerIP, err = netip.ParseAddr(f[7]); err != nil {
		return r, err
	}
	if r.PeerAS, err = parseAS(f[8]); err != nil {
		return r, err
	}
	r.Time = f[9]
	if r.Prefix, err = parsePrefix(f[10], f[11]); err != nil {
		return r, err
	}
	if err = checkUnicast(r.Prefix, f[12]); err != nil {
		return r, err
	}
	if !r.Add {
		return r, nil // del 은 속성 칸이 빈칸
	}
	r.Path = f[14]
	if f[15] != "" {
		if r.PathLen, err = strconv.Atoi(f[15]); err != nil {
			return r, err
		}
	}
	if r.Origin, r.OriginOK, err = parseOrigin(f[16]); err != nil {
		return r, err
	}
	r.Comms = f[21]
	return r, nil
}

// checkUnicast : IPv4 / IPv6 unicast 경로만 받음 (12-03 사용자 : 봉수대 오류 등으로 다른 종류가 들어와도 판정 / 이력 / 경로표에 안 넣음).
// 봉수대 unicast_prefix 의 12 번 칸 (isIPv4) 은 "1" / "0" 이고 주소 종류와 같아야 함, 멀티캐스트 주소는 안 받음 (zone 이 붙은 주소는 parsePrefix 가 거부)
func checkUnicast(p netip.Prefix, isIPv4 string) error {
	a := p.Addr()
	switch {
	case isIPv4 == "1" && !a.Is4(), isIPv4 == "0" && !a.Is6():
		return errors.New("isIPv4 column does not match the prefix : " + isIPv4)
	case isIPv4 != "1" && isIPv4 != "0":
		return errors.New("isIPv4 column is not 1 / 0 : " + isIPv4)
	case a.IsMulticast():
		return errors.New("multicast prefix is not unicast")
	}
	return nil
}

// parsePrefix : 주소 글자 + 길이 글자 -> prefix (호스트 비트는 지움, IPv4-mapped 는 IPv4 로)
func parsePrefix(addr, plen string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" { // Prefix() 가 zone 을 지우므로 여기서 거름
		return netip.Prefix{}, errors.New("prefix address has a zone")
	}
	l, err := strconv.Atoi(plen)
	if err != nil {
		return netip.Prefix{}, err
	}
	return a.Unmap().Prefix(l)
}

// ParsePeer : peer 줄 하나 -> PeerEvent
func ParsePeer(line string, buf []string) (PeerEvent, error) {
	var e PeerEvent
	f, err := splitTab(line, buf)
	if err != nil {
		return e, err
	}
	if len(f) < 10 {
		return e, errShort
	}
	switch f[0] {
	case "up":
		e.Up = true
	case "down":
	default:
		return e, errors.New("peer action is not up / down : " + f[0])
	}
	if e.Router, err = netip.ParseAddr(f[6]); err != nil {
		return e, err
	}
	if e.PeerIP, err = netip.ParseAddr(f[9]); err != nil {
		return e, err
	}
	e.PeerAS, _ = parseAS(f[8]) // 빈칸이어도 router / peer 로 처리할 수 있음
	e.Time = f[7]
	return e, nil
}

// ParseRouter : router 줄 하나 -> RouterEvent
func ParseRouter(line string, buf []string) (RouterEvent, error) {
	var e RouterEvent
	f, err := splitTab(line, buf)
	if err != nil {
		return e, err
	}
	if len(f) < 11 {
		return e, errShort
	}
	switch f[0] {
	case "init":
		e.Init = true
	case "term":
	default:
		return e, errors.New("router action is not init / term : " + f[0])
	}
	if e.Router, err = netip.ParseAddr(f[4]); err != nil {
		return e, err
	}
	e.Name = f[2]
	e.Time = f[10]
	return e, nil
}

// PathHas : AS_PATH 글자에 AS 가 있는지 (AS_SET / CONFED 안도 봄 = 기존 hijack.mon 의 \bAS\b 와 같음)
func PathHas(path string, as uint32) bool {
	n, in := uint64(0), false
	for i := 0; i <= len(path); i++ {
		if i < len(path) && path[i] >= '0' && path[i] <= '9' {
			n = n*10 + uint64(path[i]-'0')
			in = true
			continue
		}
		if in && n == uint64(as) {
			return true
		}
		n, in = 0, false
	}
	return false
}
