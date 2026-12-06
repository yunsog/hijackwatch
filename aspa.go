// SPDX-License-Identifier: Apache-2.0

package main

// aspa.go : ASPA 경로 검증 (draft-ietf-sidrops-aspa-verification-32 만 기준, 해태 /json-delta 의 aspa 표).
//
// 경로를 origin 쪽부터 AS(1) .. AS(N) 로 놓음 (AS(1) = origin, AS(N) = 우리 이웃 = AS_PATH 맨 앞, 같은 AS 반복 (prepend) 은 하나로).
// hop(x, y) = x 의 ASPA 에 y 가 있으면 Provider+, x 의 ASPA 가 있는데 y 가 없으면 Not Provider+, x 의 ASPA 가 없으면 No Attestation.
// AS_PATH 와 ASPA 만 봄 (우리 AS 는 안 씀, 12-03 사용자). 절차 (5.5 / 5.6) 는 AS(N) 으로 고름 :
//   AS(N) 이 [aspa] providers (우리 Transit) = downstream, 아니면 (고객 / 대등 peer / RS) upstream
// 5.4 : maxUp = Not Provider+ 인 첫 위로 hop AS(I) -> AS(I+1) 의 I (없으면 N), minUp = 그 hop 이 Provider+ 아닌 첫 I (없으면 N)
//       maxDown = N - J + 1, J = Not Provider+ 인 아래로 hop AS(J) -> AS(J-1) 의 가장 큰 J (없으면 N), minDown = Provider+ 아닌 것으로 같게
//   upstream   : maxUp < N = Invalid, minUp < N = Unknown, 아니면 Valid
//   downstream : maxUp + maxDown < N = Invalid, minUp + minDown < N = Unknown, 아니면 Valid
// 결과 = 규격의 3 가지 : Valid / Invalid / Unknown. AS_SET 이 경로에 있으면 Invalid (규격).

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ASPA 상태
const (
	AspaNone = iota // 판정 안 함 (ASPA 표 없음 / 경로 없음)
	AspaValid
	AspaUnknown
	AspaInvalid
)

var aspaName = [...]string{"", "valid", "unknown", "invalid"}

// hop 결과
const (
	hopNone   = iota // x 의 ASPA 없음 (No Attestation)
	hopProv          // y 가 x 의 제공자 (Provider+)
	hopNoProv        // x 의 ASPA 에 y 없음 (Not Provider+)
)

const (
	aspaMaxPath = 64 // 이보다 긴 경로 (prepend 뺀 AS 수) 는 Unknown (할당 없이 배열 하나로 셈, 규격 아님 = 안전장치)
	aspaMaxProv = 20 // Invalid 근거 글에 보이는 제공자 수 (넘으면 "... (n total)")
)

// AspaResult : 경로 하나의 ASPA 판정
type AspaResult struct {
	State      int
	Down       bool   // true = downstream 절차 (이웃이 우리 Transit), false = upstream
	ASSet      bool   // AS_SET 이 있어 Invalid
	Long       bool   // aspaMaxPath 를 넘어 보지 않음 (Unknown)
	Bad1, Bad2 uint32 // Invalid 근거 위로 hop : Bad1 의 ASPA 에 Bad2 가 없음
	Bad3, Bad4 uint32 // downstream Invalid 의 아래로 hop : Bad3 의 ASPA 에 Bad4 가 없음 (upstream 은 0)
}

// hop : x -> y (y 가 x 의 제공자인지)
func (k *RPKI) hop(x, y uint32) int {
	ps, ok := k.aspa[x]
	if !ok {
		return hopNone
	}
	if slices.Contains(ps, y) {
		return hopProv
	}
	return hopNoProv
}

// parsePath : AS_PATH 를 buf 에 origin 부터 (buf[0] = AS(1) = origin, buf[n-1] = AS(N) = 이웃), prepend 는 하나로.
// 돌려줌 = AS 수, AS_SET 있음, 너무 김
func parsePath(path string, buf *[aspaMaxPath]uint32) (n int, set, over bool) {
	for f := range strings.FieldsSeq(path) { // 이웃 -> origin 순서
		if f[0] == '{' {
			return 0, true, false
		}
		v, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			continue
		}
		if n > 0 && buf[n-1] == uint32(v) { // prepend
			continue
		}
		if n == aspaMaxPath {
			return n, false, true
		}
		buf[n] = uint32(v)
		n++
	}
	slices.Reverse(buf[:n])
	return n, false, false
}

// ValidatePath : AS_PATH (봉수대 칸 그대로 = 이웃이 앞, " 2914 1299 {328500}") 의 ASPA 상태.
// provs = 우리 Transit AS ([aspa] providers) : 이웃 AS(N) 이 여기 있으면 downstream
func (k *RPKI) ValidatePath(path string, provs map[uint32]bool) AspaResult {
	if k == nil || len(k.aspa) == 0 {
		return AspaResult{}
	}
	var buf [aspaMaxPath]uint32
	n, set, over := parsePath(path, &buf)
	switch {
	case set:
		return AspaResult{State: AspaInvalid, ASSet: true}
	case over:
		return AspaResult{State: AspaUnknown, Long: true}
	case n == 0:
		return AspaResult{}
	}
	r := AspaResult{Down: provs[buf[n-1]]}
	r.State = k.verify(buf[:n], &r)
	return r
}

// verify : 5.4 계산 + 5.5 (upstream) / 5.6 (downstream) 판정 (as[0] = AS(1) = origin). Invalid 면 r.Bad* 에 근거 hop
func (k *RPKI) verify(as []uint32, r *AspaResult) int {
	n := len(as)
	maxUp, minUp := k.upRamp(as, r)
	if !r.Down {
		switch {
		case maxUp < n:
			return AspaInvalid
		case minUp < n:
			r.Bad1, r.Bad2 = 0, 0
			return AspaUnknown
		}
		return AspaValid
	}
	maxDown, minDown := k.downRamp(as, r)
	switch {
	case maxUp+maxDown < n:
		return AspaInvalid
	case minUp+minDown < n:
		r.Bad1, r.Bad2, r.Bad3, r.Bad4 = 0, 0, 0, 0
		return AspaUnknown
	}
	r.Bad1, r.Bad2, r.Bad3, r.Bad4 = 0, 0, 0, 0
	return AspaValid
}

// upRamp : origin 부터 위로 hop AS(I) -> AS(I+1) (as[i] -> as[i+1], I = i+1). maxUp 의 hop 을 r.Bad1, r.Bad2 에
func (k *RPKI) upRamp(as []uint32, r *AspaResult) (maxUp, minUp int) {
	n := len(as)
	maxUp, minUp = n, n
	for i := 0; i < n-1; i++ {
		h := k.hop(as[i], as[i+1])
		if h != hopProv && minUp == n {
			minUp = i + 1
		}
		if h == hopNoProv {
			maxUp = i + 1
			r.Bad1, r.Bad2 = as[i], as[i+1]
			break
		}
	}
	return maxUp, minUp
}

// downRamp : 이웃부터 아래로 hop AS(J) -> AS(J-1) (as[j] -> as[j-1], J = j+1), 가장 큰 J 부터 봄. maxDown 의 hop 을 r.Bad3, r.Bad4 에
func (k *RPKI) downRamp(as []uint32, r *AspaResult) (maxDown, minDown int) {
	n := len(as)
	maxDown, minDown = n, n
	for j := n - 1; j >= 1; j-- {
		h := k.hop(as[j], as[j-1])
		if h != hopProv && minDown == n {
			minDown = n - j // N - J + 1, J = j + 1
		}
		if h == hopNoProv {
			maxDown = n - j
			r.Bad3, r.Bad4 = as[j], as[j-1]
			break
		}
	}
	return maxDown, minDown
}

// aspaText : 근거 글. 판정 때는 목록을 만들지 않고 (대부분 Unknown), 글을 만들 때만 경로를 다시 읽음
//
//	Unknown = ASPA 가 없는 AS (origin 부터. upstream 은 AS(N) 을 뺌 = 어떤 hop 의 고객 쪽도 아님), Invalid = 어긋난 hop 과 그 AS 의 ASPA 제공자 목록
func (k *RPKI) aspaText(path string, r AspaResult) string {
	dir := "upstream"
	if r.Down {
		dir = "downstream"
	}
	switch r.State {
	case AspaValid:
		return "ASPA valid (" + dir + ")"
	case AspaUnknown:
		if r.Long {
			return fmt.Sprintf("ASPA unknown: AS_PATH over %d ASes (not checked)", aspaMaxPath)
		}
		return "ASPA unknown (" + dir + "): no ASPA for " + k.noASPA(path, r.Down)
	case AspaInvalid:
		if r.ASSet {
			return "ASPA invalid: AS_SET in AS_PATH"
		}
		s := "ASPA invalid (" + dir + "): " + k.badHop(r.Bad1, r.Bad2)
		if r.Bad3 != 0 {
			s += ", " + k.badHop(r.Bad3, r.Bad4) + " (route leak)"
		}
		return s
	}
	return ""
}

// badHop : "AS<x>'s ASPA does not list AS<y> (AS<x>'s ASPA: AS<p1>, AS<p2>)"
func (k *RPKI) badHop(x, y uint32) string {
	return fmt.Sprintf("AS%d's ASPA does not list AS%d (AS%d's ASPA: %s)", x, y, x, k.provText(x))
}

// noASPA : 경로에서 ASPA 가 없는 AS 목록 ("AS400846, AS1234"). upstream 은 이웃 AS(N) 을 뺌 (어떤 hop 의 고객 쪽도 아님)
func (k *RPKI) noASPA(path string, down bool) string {
	var buf [aspaMaxPath]uint32
	n, _, _ := parsePath(path, &buf)
	last := n - 1
	if down {
		last = n
	}
	var b strings.Builder
	for i := 0; i < last; i++ {
		if _, ok := k.aspa[buf[i]]; ok {
			continue
		}
		if b.Len() > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "AS%d", buf[i])
	}
	return b.String()
}

// provText : AS 하나의 ASPA 제공자 목록 ("AS174, AS3356", aspaMaxProv 넘으면 "... (n total)")
func (k *RPKI) provText(as uint32) string {
	ps := k.aspa[as]
	var b strings.Builder
	for i, p := range ps {
		if i == aspaMaxProv {
			fmt.Fprintf(&b, ", ... (%d total)", len(ps))
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "AS%d", p)
	}
	return b.String()
}
