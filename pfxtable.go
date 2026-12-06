// SPDX-License-Identifier: Apache-2.0

package main

// pfxtable.go : prefix 표 (등록 대역, VRP, IRR 에 씀)
//
// trie 대신 "길이마다 map" : 주소 종류 (v4 / v6) x 길이 (0 ~ 128) 마다 map 하나.
// 덮는 것 찾기 = 값이 있는 길이마다 (짧은 것부터) 주소를 그 길이로 자른 열쇠를 map 에서 찾음.
// VRP 는 길이 종류가 v4 약 20, v6 약 40 이라 찾기 한 번에 map 조회 수십 번 (마이크로초 단위).
//
// GC 부담을 줄이려고 포인터가 없는 꼴 (11-23 운영 첫 스냅숏에서 GC 가 CPU 의 30 % 넘게 씀) :
//   열쇠 = [16]byte 주소 (netip.Prefix 는 안에 포인터가 있음)
//   값   = 하나뿐인 prefix 는 one[열쇠] = T (대부분), 둘 이상이면 more[열쇠] = []T 로 옮김
// T 에 포인터가 없으면 (VRP, IRRRoute) one 표는 GC 가 훑지 않음.

import (
	"net/netip"
	"sort"
)

type pfxKey [16]byte

type PfxTable[T any] struct {
	one  [2][129]map[pfxKey]T   // [0] IPv4, [1] IPv6. 값이 하나인 prefix
	more [2][129]map[pfxKey][]T // 값이 둘 이상인 prefix (넣은 순서대로)
	lens [2][]int               // 값이 있는 길이 (오름차순)
	n    int                    // 값 수
}

// famIndex : IPv4 = 0, IPv6 = 1
func famIndex(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// keyOf : (주소 종류, 길이, 열쇠). p 는 Masked 여야 함
func keyOf(p netip.Prefix) (int, int, pfxKey) {
	return famIndex(p.Addr()), p.Bits(), pfxKey(p.Addr().As16())
}

// Add : prefix 에 값 하나를 더함 (같은 prefix 에 여러 값이면 넣은 순서대로)
func (t *PfxTable[T]) Add(p netip.Prefix, v T) {
	f, l, k := keyOf(p.Masked())
	if t.one[f][l] == nil {
		t.one[f][l] = make(map[pfxKey]T)
		t.more[f][l] = make(map[pfxKey][]T)
		t.lens[f] = append(t.lens[f], l)
		sort.Ints(t.lens[f])
	}
	t.n++
	if vs, ok := t.more[f][l][k]; ok {
		t.more[f][l][k] = append(vs, v)
		return
	}
	if old, ok := t.one[f][l][k]; ok { // 둘째 값 : more 로 옮김
		delete(t.one[f][l], k)
		t.more[f][l][k] = []T{old, v}
		return
	}
	t.one[f][l][k] = v
}

// Remove : prefix 의 값 중 match 가 true 인 것을 하나 지움. 지웠으면 true
func (t *PfxTable[T]) Remove(p netip.Prefix, match func(T) bool) bool {
	f, l, k := keyOf(p.Masked())
	if t.one[f][l] == nil {
		return false
	}
	if v, ok := t.one[f][l][k]; ok {
		if !match(v) {
			return false
		}
		delete(t.one[f][l], k)
		t.n--
		return true
	}
	vs := t.more[f][l][k]
	for i, v := range vs {
		if match(v) {
			vs = append(vs[:i], vs[i+1:]...)
			if len(vs) == 1 { // 하나 남음 : one 으로
				delete(t.more[f][l], k)
				t.one[f][l][k] = vs[0]
			} else {
				t.more[f][l][k] = vs
			}
			t.n--
			return true
		}
	}
	return false
}

// eachAt : 열쇠 하나의 값마다 fn (fn 이 false 면 멈추고 false). 값이 없으면 found = false
func (t *PfxTable[T]) eachAt(f, l int, k pfxKey, fn func(T) bool) (found, cont bool) {
	if t.one[f][l] == nil {
		return false, true
	}
	if v, ok := t.one[f][l][k]; ok {
		return true, fn(v)
	}
	vs, ok := t.more[f][l][k]
	for _, v := range vs {
		if !fn(v) {
			return true, false
		}
	}
	return ok, true
}

// Each : prefix 와 똑같은 항목의 값마다 fn (fn 이 false 면 멈춤)
func (t *PfxTable[T]) Each(p netip.Prefix, fn func(T) bool) {
	f, l, k := keyOf(p.Masked())
	t.eachAt(f, l, k, fn)
}

// Len : 값 수
func (t *PfxTable[T]) Len() int { return t.n }

// Covering : p 를 덮는 (p 와 같거나 짧은) prefix 의 값마다 짧은 것부터 fn. fn 이 false 면 멈춤
func (t *PfxTable[T]) Covering(p netip.Prefix, fn func(q netip.Prefix, v T) bool) {
	f := famIndex(p.Addr())
	for _, l := range t.lens[f] {
		if l > p.Bits() {
			return
		}
		q, err := p.Addr().Prefix(l)
		if err != nil {
			return
		}
		if _, cont := t.eachAt(f, l, pfxKey(q.Addr().As16()), func(v T) bool { return fn(q, v) }); !cont {
			return
		}
	}
}

// Longest : p 를 덮는 것 중 값이 있는 가장 긴 prefix (없으면 ok = false). 값은 Each 로
func (t *PfxTable[T]) Longest(p netip.Prefix) (netip.Prefix, bool) {
	f := famIndex(p.Addr())
	ls := t.lens[f]
	for i := len(ls) - 1; i >= 0; i-- {
		l := ls[i]
		if l > p.Bits() {
			continue
		}
		q, err := p.Addr().Prefix(l)
		if err != nil {
			continue
		}
		k := pfxKey(q.Addr().As16())
		if _, ok := t.one[f][l][k]; ok {
			return q, true
		}
		if _, ok := t.more[f][l][k]; ok {
			return q, true
		}
	}
	return netip.Prefix{}, false
}

// All : 모든 (prefix, 값) 마다 fn (시험 / 비교용, 순서 없음)
func (t *PfxTable[T]) All(fn func(p netip.Prefix, v T)) {
	for f := range 2 {
		for _, l := range t.lens[f] {
			for k, v := range t.one[f][l] {
				fn(keyPrefix(f, l, k), v)
			}
			for k, vs := range t.more[f][l] {
				for _, v := range vs {
					fn(keyPrefix(f, l, k), v)
				}
			}
		}
	}
}

// keyPrefix : 열쇠 -> prefix
func keyPrefix(f, l int, k pfxKey) netip.Prefix {
	a := netip.AddrFrom16(k)
	if f == 0 {
		a = a.Unmap()
	}
	return netip.PrefixFrom(a, l)
}
