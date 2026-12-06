// SPDX-License-Identifier: Apache-2.0

package main

// watch.go : 감시 목록 (등록 대역 reg + 예외 white)
//
// 파일 한 줄 = 종류 (reg / white) \t prefix \t AS \t 구분 (category 번호) \t 설명   (# 은 주석)
//   reg   198.18.0.0/15  64500 1  우리망       등록 대역 : 이 안의 경로는 origin 이 이 AS 이거나 AS_PATH 에 이 AS 가 있어야 함
//   white 203.0.113.0/24 64501 1  고객 이전   예외 : 이 안에서 origin / AS_PATH 에 이 AS 가 있으면 경보는 내되 메일 안 함
// 처음 파일 = nms hijack DB prefix_reg / prefix_white (+6) 를 그대로 옮김 (2026-11-23).
// 찾는 규칙 : reg = 덮는 (같거나 짧은) prefix 의 줄 모두 (11-27 사용자 : 가장 긴 것만이 아님. 하나라도 origin / AS_PATH 에 있으면 정상,
//   구분 / 설명은 맞은 줄, 없으면 덮는 가장 긴 것의 앞 줄) / white = 덮는 것 모두, 긴 것부터.
//   기존 hijack.mon 은 같은 prefix 면 앞 줄 하나만 봄 -> 11-25 부터 같은 prefix 에 여러 AS (MOAS, 국내 기준선) 를 허용 (decisions 26)

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const maxWatch = 1000000 // 감시 목록 줄 수 상한

type WatchEntry struct {
	Prefix   netip.Prefix
	AS       uint32
	Category int // 구분 (회사 / 망 ... 설정 [http] category.<n> 의 번호)
	Descr    string
	Line     int // 파일 줄 번호 (근거에 보임)
}

type Watch struct {
	reg, white PfxTable[WatchEntry]
}

// LoadWatch : 감시 목록 파일 읽기. 틀린 줄이 하나라도 있으면 오류 (직전 목록을 그대로 쓰게)
func LoadWatch(path string) (*Watch, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	w := &Watch{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if w.reg.Len()+w.white.Len() >= maxWatch {
			return nil, fmt.Errorf("%s : line %d skipped", path, maxWatch)
		}
		kind, e, err := parseWatchLine(line, n)
		if err != nil {
			return nil, fmt.Errorf("%s:%d : %v", path, n, err)
		}
		if kind == "reg" {
			w.reg.Add(e.Prefix, e)
		} else {
			w.white.Add(e.Prefix, e)
		}
	}
	return w, sc.Err()
}

// parseWatchLine : 한 줄 -> (종류, 항목)
func parseWatchLine(line string, n int) (string, WatchEntry, error) {
	var e WatchEntry
	f := strings.Split(line, "\t")
	if len(f) < 4 {
		return "", e, fmt.Errorf("%d fields (kind prefix AS category [description])", len(f))
	}
	kind := f[0]
	if kind != "reg" && kind != "white" {
		return "", e, fmt.Errorf("kind is not reg / white : %q", kind)
	}
	p, err := netip.ParsePrefix(f[1])
	if err != nil {
		return "", e, err
	}
	as, err := parseAS(f[2])
	if err != nil {
		return "", e, fmt.Errorf("AS : %v", err)
	}
	cat, err := strconv.Atoi(f[3])
	if err != nil {
		return "", e, fmt.Errorf("category : %v", err)
	}
	e = WatchEntry{Prefix: p.Masked(), AS: as, Category: cat, Line: n}
	if len(f) > 4 {
		e.Descr = f[4]
	}
	return kind, e, nil
}

// Best : p 를 덮는 등록 대역 중 가장 긴 것 (같은 prefix 면 파일 앞 줄)
func (w *Watch) Best(p netip.Prefix) (WatchEntry, bool) {
	q, ok := w.reg.Longest(p)
	if !ok {
		return WatchEntry{}, false
	}
	var e WatchEntry
	w.reg.Each(q, func(v WatchEntry) bool { e = v; return false }) // 같은 prefix 면 파일 앞 줄
	return e, true
}

// Match : p 를 덮는 (같거나 짧은) 등록 대역의 줄 모두와 비교 (11-27 사용자 : 가장 긴 것만이 아니라 덮는 것 모두).
// found = 등록 대역 안, allowed = 덮는 줄 중 하나의 AS 가 origin 이거나 AS_PATH 에 있음.
// e = 맞은 줄 (allowed 가 아니면 덮는 가장 긴 등록 대역의 앞 줄 = 경보의 구분 / 설명)
func (w *Watch) Match(p netip.Prefix, origin uint32, path string) (e WatchEntry, found, allowed bool) {
	var last netip.Prefix
	w.reg.Covering(p, func(q netip.Prefix, v WatchEntry) bool {
		if q != last { // Covering 은 짧은 것부터 = 마지막에 바뀐 것이 가장 긴 등록 대역의 앞 줄
			e, found, last = v, true, q
		}
		if v.AS == origin || PathHas(path, v.AS) {
			e, allowed = v, true
			return false
		}
		return true
	})
	return e, found, allowed
}

// WhiteMatch : p 를 덮는 예외 중 origin 이거나 AS_PATH 에 있는 AS 의 것 (긴 것부터 첫 번째)
func (w *Watch) WhiteMatch(p netip.Prefix, origin uint32, path string) (WatchEntry, bool) {
	var all []WatchEntry
	w.white.Covering(p, func(_ netip.Prefix, v WatchEntry) bool {
		all = append(all, v)
		return true
	})
	for i := len(all) - 1; i >= 0; i-- { // Covering 은 짧은 것부터 -> 뒤에서부터 = 긴 것부터
		if all[i].AS == origin || PathHas(path, all[i].AS) {
			return all[i], true
		}
	}
	return WatchEntry{}, false
}

// Counts : (reg 수, white 수)
func (w *Watch) Counts() (int, int) { return w.reg.Len(), w.white.Len() }

// WhiteFor : p 를 덮는 예외 중 AS 가 as 인 가장 긴 것 (화면의 "이미 등록됨" 확인, 기존 GetRegister 와 같음)
func (w *Watch) WhiteFor(p netip.Prefix, as uint32) (WatchEntry, bool) {
	var best WatchEntry
	found := false
	w.white.Covering(p, func(_ netip.Prefix, v WatchEntry) bool {
		if v.AS == as {
			best, found = v, true // 짧은 것부터 = 마지막이 가장 긴 것
		}
		return true
	})
	return best, found
}
