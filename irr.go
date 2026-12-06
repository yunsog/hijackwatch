// SPDX-License-Identifier: Apache-2.0

package main

// irr.go : IRR 덤프 (RPSL, RFC 2622) 해석 + (prefix, origin, source) 표
//
// RPSL 덤프 모양 (RIPE / APNIC / ARIN / AFRINIC / LACNIC / RADB / NTTCOM 확인, 2026-11-23)
//   # 또는 % 로 시작하는 줄 = 주석
//   빈 줄 = 객체 끝 (ARIN 처럼 빈 줄 없이 다음 객체가 바로 오면 첫 속성 이름 (route: 등) 으로도 나눔)
//   "이름: 값"            속성. 이름은 대소문자 구별 안 함
//   " 값" / "\t값" / "+"  앞 속성의 이어지는 줄
//   값 안의 # 뒤 = 주석 (RFC 2622 2 장)
// 쓰는 객체 : route / route6 (prefix + origin). 나머지는 건너뜀 (as-set 도 : 판정에 쓰지 않아 12-03 뺌).
// IRR 은 "맞는 답" 이 없음 : 같은 prefix 에 source 마다 다른 origin 이 흔함. 판정에서는 근거로만 (docs/decisions.md 4).

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	irrMaxLine     = 1 << 20  // 줄 하나 최대
	irrMaxObjLines = 20000    // 객체 하나의 줄 수 상한
	irrMaxRoutes   = 30000000 // source 하나의 route 수 상한
)

// IRRSource : 설정 [irr] source.<이름> (순서 = 우선순위)
type IRRSource struct {
	Name string
	Auth bool     // RIR (주소 보유자만 등록) = true, RADB 계열 = false
	URLs []string // 덤프 주소 (https:// 또는 ftp://)
}

// IRRRoute : route / route6 객체 하나 (prefix 는 표의 열쇠)
type IRRRoute struct {
	Origin uint32
	Src    uint8 // IRR.Sources 의 번호
}

// IRRStat : source 하나를 읽은 결과
type IRRStat struct {
	Routes, Route6, Dup, Bad int
	BadSample                []string // 버린 까닭 앞 5 개 (운영자가 봄)
}

// bad : 버린 것 하나를 셈 (까닭은 앞 5 개만 남김)
func (x *IRR) bad(si int, why string) {
	st := &x.Stat[si]
	st.Bad++
	if len(st.BadSample) < 5 {
		if len(why) > 120 {
			why = why[:120]
		}
		st.BadSample = append(st.BadSample, why)
	}
}

type IRR struct {
	Sources []IRRSource
	Stat    []IRRStat
	routes  PfxTable[IRRRoute]
}

// NewIRR : 빈 표
func NewIRR(src []IRRSource) *IRR {
	return &IRR{Sources: src, Stat: make([]IRRStat, len(src))}
}

// rpslAttr : 속성 하나
type rpslAttr struct{ name, value string }

// LoadRPSL : 덤프 하나를 읽어 source si 로 넣음
func (x *IRR) LoadRPSL(r io.Reader, si int) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), irrMaxLine)
	var obj []rpslAttr
	skip := false // 지금 객체 = 쓰지 않는 종류 (mntner, route-set 등) : 속성을 담지 않고 건너뜀
	over := false // 지금 객체 = 줄 수 상한을 넘음 : 끝나면 한 번 세고 버림
	flush := func() {
		if over {
			x.bad(si, "object line limit exceeded : "+obj[0].value)
		} else if len(obj) > 0 {
			x.addObject(obj, si)
		}
		obj, skip, over = obj[:0], false, false
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == "":
			flush()
		case line[0] == '#' || line[0] == '%':
			// 주석 줄
		case line[0] == ' ' || line[0] == '\t' || line[0] == '+':
			if len(obj) > 0 && !over { // 이어지는 줄 (내용 없는 "+" 줄도 있음 : 끝 공백을 지움)
				a := &obj[len(obj)-1]
				a.value = strings.TrimSpace(a.value + " " + cutComment(strings.TrimSpace(line[1:])))
			}
		default:
			name, val, ok := strings.Cut(line, ":")
			if !ok {
				if !skip {
					x.bad(si, "line without ':' : "+line)
				}
				continue
			}
			name = strings.ToLower(strings.TrimSpace(name))
			if isClass(name) && (len(obj) > 0 || skip) { // 빈 줄 없이 새 객체 (ARIN)
				flush()
			}
			if len(obj) == 0 && !isClass(name) {
				skip = true
			}
			if skip || over {
				continue
			}
			if len(obj) >= irrMaxObjLines {
				over = true
				continue
			}
			obj = append(obj, rpslAttr{name, cutComment(strings.TrimSpace(val))})
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s : %w", x.Sources[si].Name, err)
	}
	return nil
}

// isClass : 새 객체를 여는 속성 이름 (쓰는 것만)
func isClass(name string) bool {
	return name == "route" || name == "route6"
}

// cutComment : 값의 # 뒤를 지움
func cutComment(v string) string {
	if i := strings.IndexByte(v, '#'); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return v
}

// addObject : 객체 하나 (이상하면 그 객체만 버림, panic 도 그 객체만)
func (x *IRR) addObject(obj []rpslAttr, si int) {
	defer func() {
		if e := recover(); e != nil {
			x.bad(si, fmt.Sprintf("panic %v : %s", e, obj[0].value))
		}
	}()
	switch obj[0].name {
	case "route", "route6":
		x.addRoute(obj, si)
	}
}

// addRoute : route / route6 -> 표 (같은 (prefix, origin, source) 는 한 번)
func (x *IRR) addRoute(obj []rpslAttr, si int) {
	st := &x.Stat[si]
	p, err := parseRPSLPrefix(obj[0].value)
	if err != nil || (obj[0].name == "route") != p.Addr().Is4() {
		x.bad(si, obj[0].name+" prefix : "+obj[0].value)
		return
	}
	p = p.Masked()
	n := 0
	for _, a := range obj[1:] {
		if a.name != "origin" {
			continue
		}
		as, err := parseASText(strings.ToUpper(a.value))
		if err != nil {
			x.bad(si, "origin : "+a.value+" ("+obj[0].value+")")
			continue
		}
		n++
		if x.hasRoute(p, as, si) {
			st.Dup++
			continue
		}
		if st.Routes+st.Route6 >= irrMaxRoutes {
			x.bad(si, "route count limit exceeded")
			return
		}
		x.routes.Add(p, IRRRoute{as, uint8(si)})
		if p.Addr().Is4() {
			st.Routes++
		} else {
			st.Route6++
		}
	}
	if n == 0 {
		x.bad(si, "missing origin : "+obj[0].value)
	}
}

// parseRPSLPrefix : prefix 글자. IPv4 마디 앞의 0 ("064.006.160.000/19", ARIN) 은 10 진수로 읽음
// (Go netip 은 8 진수로 오해될 수 있어 거부함. RPSL 은 10 진수 마디)
func parseRPSLPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err == nil || strings.Contains(s, ":") {
		return p, err
	}
	addr, plen, ok := strings.Cut(s, "/")
	oct := strings.Split(addr, ".")
	if !ok || len(oct) != 4 {
		return p, err
	}
	for i, o := range oct {
		n, e := strconv.Atoi(o)
		if e != nil || n < 0 || n > 255 || len(o) > 3 {
			return p, err
		}
		oct[i] = strconv.Itoa(n)
	}
	return netip.ParsePrefix(strings.Join(oct, ".") + "/" + plen)
}

// hasRoute : 같은 (prefix, origin, source) 가 이미 있는지
func (x *IRR) hasRoute(p netip.Prefix, as uint32, si int) bool {
	found := false
	x.routes.Each(p, func(r IRRRoute) bool {
		found = r.Origin == as && int(r.Src) == si
		return !found
	})
	return found
}

// IRRResult : 경로 하나의 IRR 근거 (수와 RIR 여부만 : 판정마다 할당하지 않게. 글은 Describe)
type IRRResult struct {
	Prefix     netip.Prefix // 근거가 된 route 객체의 prefix (Match 면 이 origin 이 있는 가장 긴 것, 아니면 덮는 것 중 가장 긴 것)
	Exact      bool         // 경로와 같은 prefix
	Match      int          // origin 이 같은 객체 수 (덮는 것 모두)
	Others     int          // origin 이 다른 객체 수 (덮는 것 모두)
	MatchAuth  bool         // origin 이 같은 객체 중 RIR (auth) 것이 있음
	OthersAuth bool         // origin 이 다른 객체 중 RIR 것이 있음
}

// Lookup : 경로 (p, origin) 를 덮는 (같거나 짧은) route 객체 모두로 판단 (11-27 사용자 : 가장 긴 것만이 아니라 덮으면 됨).
// 하나라도 이 origin 이면 Match. 없으면 ok = false
func (x *IRR) Lookup(p netip.Prefix, origin uint32) (res IRRResult, ok bool) {
	var other netip.Prefix // 다른 origin 객체가 있는 가장 긴 prefix (Match 가 없을 때 근거)
	x.routes.Covering(p, func(q netip.Prefix, v IRRRoute) bool {
		ok = true
		auth := x.Sources[v.Src].Auth
		if v.Origin == origin {
			res.Match++
			res.MatchAuth = res.MatchAuth || auth
			res.Prefix = q // 짧은 것부터 = 마지막이 가장 긴 것
		} else {
			res.Others++
			res.OthersAuth = res.OthersAuth || auth
			other = q
		}
		return true
	})
	if res.Match == 0 {
		res.Prefix = other
	}
	res.Exact = res.Prefix == p
	return res, ok
}

// Describe : prefix q 의 route 객체 중 origin 이 같은 것 (same) 또는 다른 것을 "AS1 (RIPE), AS2 (RADB)" (많으면 앞 5 개 + 개수)
func (x *IRR) Describe(q netip.Prefix, origin uint32, same bool) string {
	var b strings.Builder
	n := 0
	x.routes.Each(q, func(r IRRRoute) bool {
		if (r.Origin == origin) != same {
			return true
		}
		if n < 5 {
			if n > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "AS%d (%s)", r.Origin, x.Sources[r.Src].Name)
		}
		n++
		return true
	})
	if n > 5 {
		fmt.Fprintf(&b, " and %d more", n-5)
	}
	return b.String()
}

// DescribeOthers : p 를 덮는 route 객체 중 origin 이 다른 것 모두 = "10.0.0.0/8 AS1234 (RADB), 10.0.0.0/24 AS2345 (RIPE)", 짧은 prefix 부터
// (IRR Mismatch 근거 글, 11-27 사용자 : 모두). 입력 안전 상한 irrDescribeMax 개 (넘으면 " 외 N 개")
func (x *IRR) DescribeOthers(p netip.Prefix, origin uint32) string {
	var b strings.Builder
	n := 0
	x.routes.Covering(p, func(q netip.Prefix, r IRRRoute) bool {
		if r.Origin == origin {
			return true
		}
		if n < irrDescribeMax {
			if n > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%v AS%d (%s)", q, r.Origin, x.Sources[r.Src].Name)
		}
		n++
		return true
	})
	if n > irrDescribeMax {
		fmt.Fprintf(&b, " and %d more", n-irrDescribeMax)
	}
	return b.String()
}

const irrDescribeMax = 200

// Len : route + route6 수
func (x *IRR) Len() int { return x.routes.Len() }
