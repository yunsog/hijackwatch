// SPDX-License-Identifier: Apache-2.0

package main

// hist.go : 과거 BGP 이력 = (prefix, origin) 마다 있던 시간 (docs/plan.md 3 장 근거 4, decisions 16)
//
// 봉수대 스트림의 판정한 add 마다 See (스냅숏 = 지금 경로표 전체, 그 뒤 실시간).
// 지금 경로표에 있는지 (Held = 이 경로를 가진 router / peer 수) 는 cur.go 가 셈 ->
// 시 (hour) 가 바뀌면 MarkHeld 가 지금 있는 경로 모두를 "이번 시에 있었음" 으로 (add 가 다시 오지 않는 오래된 경로도 셈).
// 셈 : First = 이번에 있기 시작한 시, Hours = 그 뒤 있던 시 수, Last = 마지막으로 있던 시.
//   forget (기본 30 일) 넘게 빠졌다가 다시 나오면 새로 셈 (First = 지금, Hours = 1).
// 판정 (judge.go) : 있던 시간 >= [judge] known (운영 처음 6h, 설계 7d) = "오래 있던 경로" (감점), 이력에 없던 origin = "새 origin" (가점).
// prefix 하나에 origin 을 histMaxOrigins 개까지 (넘으면 지금 없는 것 중 마지막으로 본 시가 가장 오래된 것을 바꿈).
// 시 = 유닉스 시 (초 / 3600). 한 시간에 한 번 이상 본 것만 셈 (줄마다 시각을 적지 않음).
// GC 부담이 없게 포인터 없는 꼴 : prefix -> 번호 (map), 번호 -> 칸 (슬라이스). cur 는 번호 + 칸으로 가리킴.
// 파일 = gzip TSV : 첫 줄 "# since-hour <시>", 다음 줄부터 prefix \t origin \t 처음 시 \t 마지막 시 \t 있던 시 수.
//   Held 는 저장 안 함 (다시 시작하면 봉수대 스냅숏으로 다시 셈). 처음 판 (일 단위 "# since <날>", 4 칸) 도 읽음.

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	histMaxOrigins  = 4
	histMaxKeys     = 20000000 // prefix 수 상한
	histForgetHours = 30 * 24  // 기본 : 이만큼 넘게 빠졌던 경로는 새로 셈
)

type histKey struct {
	a    pfxKey
	bits uint8
}

type histOrigin struct {
	Origin      uint32
	First, Last uint32 // 유닉스 시. First = 0 이면 빈 칸
	Hours       uint16 // First 부터 있던 시 수 (최대 65535 = 약 7 년)
	Held        uint16 // 지금 이 경로를 가진 (router, peer) 수 (cur.go 가 셈)
	FirstAt     uint32 // First 의 정확한 시각 (유닉스 초, 화면 / 근거 글의 분 = 11-27 사용자). 0 = 옛 파일 (First 시 정각으로 봄)
}

// firstAt : 처음 본 시각 (유닉스 초)
func (o histOrigin) firstAt() uint32 {
	if o.FirstAt != 0 {
		return o.FirstAt
	}
	return o.First * 3600
}

// secOf : 시 now 안의 지금 시각 (유닉스 초). 시가 바뀌었는데 now 가 아직 옛 시면 그 시의 끝 (now 는 상주 모드가 1 분마다 고침)
func secOf(now uint32) uint32 {
	t := time.Now().Unix()
	switch h := uint32(t / 3600); {
	case h == now:
		return uint32(t)
	case h > now:
		return now*3600 + 3599
	}
	return now * 3600
}

type histEntry struct {
	o    [histMaxOrigins]histOrigin
	k    histKey
	f    uint8 // 0 = IPv4, 1 = IPv6
	used bool  // false = 지운 번호 (free 에 있음)
}

type History struct {
	ids     [2]map[histKey]uint32 // prefix -> 번호. [0] IPv4, [1] IPv6
	ents    []histEntry           // 번호 -> 칸
	free    []uint32              // 지운 번호 (다시 씀)
	Since   uint32                // 모으기 시작한 시
	Forget  uint32                // 이만큼 (시) 넘게 빠졌던 경로는 새로 셈 ([judge] forget)
	nlen    [2][129]uint32        // prefix 길이별 수 (Cover 가 있는 길이만 찾음)
	gone    map[uint32]bool       // 어떤 origin 의 Held 가 0 이 된 번호 (TakeGone 이 가져감, 11-28 : 이전 origin 사라짐 = 열린 건 다시 판정)
	goneAll bool                  // gone 이 상한을 넘음 / 스냅숏 끝 = 열린 건 모두 다시 판정
}

const histGoneMax = 100000 // gone 상한 (넘으면 goneAll)

// NewHistory : 빈 이력 (지금부터)
func NewHistory(now uint32) *History {
	return &History{ids: [2]map[histKey]uint32{{}, {}}, Since: now, Forget: histForgetHours}
}

// hourOf : 시각 -> 유닉스 시
func hourOf(t time.Time) uint32 { return uint32(t.Unix() / 3600) }

// hourStr : 유닉스 시 -> "2006-01-02 15시" (이 서버 시각)
func hourStr(h uint32) string { return time.Unix(int64(h)*3600, 0).Format("2006-01-02 15:04") }

// secStr : 유닉스 초 -> "2006-01-02 15:04" (11-27 사용자 : "15시" 대신 시:분)
func secStr(s uint32) string { return time.Unix(int64(s), 0).Format("2006-01-02 15:04") }

func histKeyOf(p netip.Prefix) (int, histKey) {
	f, l, k := keyOf(p.Masked())
	return f, histKey{k, uint8(l)}
}

// Len : prefix 수
func (h *History) Len() int { return len(h.ids[0]) + len(h.ids[1]) }

// find : prefix 번호 (없으면 ok = false)
func (h *History) find(p netip.Prefix) (uint32, bool) {
	f, k := histKeyOf(p)
	id, ok := h.ids[f][k]
	return id, ok
}

// add : prefix 번호. 없으면 새로 (지운 번호를 먼저 씀), 상한이면 ok = false
func (h *History) add(f int, k histKey) (uint32, bool) {
	if id, ok := h.ids[f][k]; ok {
		return id, true
	}
	if h.Len() >= histMaxKeys {
		return 0, false
	}
	e := histEntry{k: k, f: uint8(f), used: true}
	var id uint32
	if n := len(h.free); n > 0 {
		id, h.free = h.free[n-1], h.free[:n-1]
		h.ents[id] = e
	} else {
		id = uint32(len(h.ents))
		h.ents = append(h.ents, e)
	}
	h.ids[f][k] = id
	h.nlen[f][k.bits]++
	return id, true
}

// mark : 이 경로가 이번 시에 있었음. forget 넘게 빠졌었으면 새로 셈 (= true)
func (o *histOrigin) mark(now, forget uint32) (reset bool) {
	switch {
	case now <= o.Last: // 이번 시에 이미 셈 (시계가 뒤로 가도 그대로)
		return false
	case now-o.Last > forget:
		reset = true
		o.First, o.Hours, o.FirstAt = now, 1, now*3600 // See 는 이 뒤 정확한 초로 고침
	case o.Hours < math.MaxUint16:
		o.Hours++
	}
	o.Last = now
	return reset
}

// slotFor : origin 의 칸. 없으면 빈 칸, 빈 칸도 없으면 지금 없는 것 중 마지막으로 본 시가 가장 오래된 칸 (새것 = true).
// 모두 지금 있는 경로면 -1
func (e *histEntry) slotFor(origin uint32) (int, bool) {
	slot := -1
	for i := range e.o {
		o := &e.o[i]
		switch {
		case o.First == 0:
			if slot < 0 || e.o[slot].First != 0 {
				slot = i
			}
		case o.Origin == origin:
			return i, false
		case o.Held == 0 && (slot < 0 || (e.o[slot].First != 0 && o.Last < e.o[slot].Last)):
			slot = i
		}
	}
	return slot, true
}

// See : (prefix, origin) 을 지금 봄 -> (prefix 번호, 칸). 상한 / 칸 없음이면 ok = false (적지 않음)
func (h *History) See(p netip.Prefix, origin uint32, now uint32) (uint32, uint8, bool) {
	f, k := histKeyOf(p)
	id, ok := h.add(f, k)
	if !ok {
		return 0, 0, false
	}
	e := &h.ents[id]
	slot, fresh := e.slotFor(origin)
	if slot < 0 {
		return 0, 0, false
	}
	if fresh {
		e.o[slot] = histOrigin{Origin: origin, First: now, Last: now, Hours: 1, FirstAt: secOf(now)}
	} else if o := &e.o[slot]; o.mark(now, h.Forget) {
		o.FirstAt = secOf(now) // forget 넘게 빠졌다가 다시 = 새로 셈
	}
	return id, uint8(slot), true
}

// hold : 이 경로를 가진 peer 수 +1 / -1 (cur.go)
func (h *History) hold(id uint32, slot uint8, up bool) {
	o := &h.ents[id].o[slot]
	switch {
	case up && o.Held < math.MaxUint16:
		o.Held++
	case !up && o.Held > 0:
		o.Held--
		if o.Held == 0 {
			h.noteGone(id)
		}
	}
}

// noteGone : 이 번호의 어떤 origin 을 가진 peer 가 없어짐
func (h *History) noteGone(id uint32) {
	if h.goneAll {
		return
	}
	if len(h.gone) >= histGoneMax {
		h.gone, h.goneAll = nil, true
		return
	}
	if h.gone == nil {
		h.gone = map[uint32]bool{}
	}
	h.gone[id] = true
}

// GoneAll : 다음 TakeGone 이 "모두" 를 돌려줌 (스냅숏 끝 : 스냅숏 동안은 Held 가 덜 세어져 사라짐 판정을 하지 않았음)
func (h *History) GoneAll() { h.gone, h.goneAll = nil, true }

// TakeGone : 지난번 뒤 어떤 origin 이 사라진 prefix 들 (all = 모두 다시 볼 것). 가져가면 비움
func (h *History) TakeGone() (ps []netip.Prefix, all bool) {
	ps, all = nil, h.goneAll
	if !all {
		for id := range h.gone {
			if e := &h.ents[id]; e.used {
				ps = append(ps, keyPrefix(int(e.f), int(e.k.bits), e.k.a))
			}
		}
	}
	h.gone, h.goneAll = nil, false
	return ps, all
}

// AllGone : 이 목록 (CoverOthers) 의 origin 을 지금 가진 peer 가 하나도 없음
func AllGone(list []HistPfxAS) bool {
	for _, x := range list {
		if x.Held > 0 {
			return false
		}
	}
	return true
}

// clearHeld : 모두 "지금 없음" 으로 (스트림 다시 연결 = 스냅숏으로 다시 셈)
func (h *History) clearHeld() {
	h.gone, h.goneAll = nil, false // 스냅숏으로 다시 셈 (끝에 GoneAll)
	for id := range h.ents {
		for i := range h.ents[id].o {
			h.ents[id].o[i].Held = 0
		}
	}
}

// Lookup : 이 prefix 의 origin 칸 (seen = 있음) + 다른 origin 중 since 시 이후에 본 것의 수와 그중 하나 (할당 없음)
func (h *History) Lookup(p netip.Prefix, origin uint32, since uint32) (mine histOrigin, seen bool, others int, another uint32) {
	id, ok := h.find(p)
	if !ok {
		return
	}
	for _, o := range h.ents[id].o {
		switch {
		case o.First == 0:
		case o.Origin == origin:
			mine, seen = o, true
		case o.Last >= since:
			others++
			another = o.Origin
		}
	}
	return
}

// HistCover : Cover 결과. 이 origin 의 칸은 덮는 prefix 모두 중 가장 나은 것 (forget 안 -> 있던 시간이 긴 것)
type HistCover struct {
	Mine    histOrigin   // 이 origin 의 칸 (Seen 일 때)
	MinePfx netip.Prefix // Mine 이 있는 prefix (경로와 같거나 덮는 것)
	Seen    bool         // 덮는 prefix 어디에든 이 origin 이 있음
	Others  int          // 덮는 prefix 들의 다른 origin 중 since 시 이후에 본 것의 수 (같은 AS 는 한 번)
	Another uint32       // 그중 하나
}

// Cover : p 를 덮는 (같거나 짧은) prefix 모두의 이력에서 origin 을 찾음 (11-27 사용자 : 가장 긴 것만이 아니라 덮으면 됨).
// 있는 길이만 찾음 (nlen). now = forget 안인지 가를 때
func (h *History) Cover(p netip.Prefix, origin, since, now uint32) (c HistCover) {
	f, _ := histKeyOf(p)
	var seen [8]uint32               // 다른 origin 중복 세지 않기 (넘으면 그냥 셈)
	for l := 1; l <= p.Bits(); l++ { // /0 (default route) 은 보지 않음 = 옛 이력 파일에 남은 것 (11-27 사용자)
		if h.nlen[f][l] == 0 {
			continue
		}
		q, err := p.Addr().Prefix(l)
		if err != nil {
			break
		}
		id, ok := h.find(q)
		if !ok {
			continue
		}
		for _, o := range h.ents[id].o {
			switch {
			case o.First == 0:
			case o.Origin == origin:
				if !c.Seen || h.better(o, c.Mine, now) {
					c.Mine, c.MinePfx, c.Seen = o, q, true
				}
			case o.Last >= since:
				if dup(seen[:min(c.Others, len(seen))], o.Origin) {
					continue
				}
				if c.Others < len(seen) {
					seen[c.Others] = o.Origin
				}
				c.Others++
				c.Another = o.Origin
			}
		}
	}
	return c
}

// HistPfxAS : 이력의 (prefix, origin) 하나 (근거 글)
type HistPfxAS struct {
	Prefix netip.Prefix
	Origin uint32
	Held   uint16 // 지금 이 경로를 가진 (router, peer) 수 (상주 모드만 셈, 11-28)
	Last   uint32 // 마지막으로 있던 시 (유닉스 시)
}

// CoverOthers : p 를 덮는 prefix 모두에서 origin 이 아닌 (prefix, origin) 중 since 시 이후에 본 것 모두, 짧은 prefix 부터 (근거 글을 만들 때만 = 할당).
// 수는 덮는 prefix 길이 수 x histMaxOrigins 를 넘지 않음
func (h *History) CoverOthers(p netip.Prefix, origin, since uint32) []HistPfxAS {
	f, _ := histKeyOf(p)
	var out []HistPfxAS
	for l := 1; l <= p.Bits(); l++ { // /0 (default route) 은 보지 않음 = 옛 이력 파일에 남은 것 (11-27 사용자)
		if h.nlen[f][l] == 0 {
			continue
		}
		q, err := p.Addr().Prefix(l)
		if err != nil {
			break
		}
		id, ok := h.find(q)
		if !ok {
			continue
		}
		for _, o := range h.ents[id].o {
			if o.First != 0 && o.Origin != origin && o.Last >= since {
				out = append(out, HistPfxAS{q, o.Origin, o.Held, o.Last})
			}
		}
	}
	return out
}

// better : a 가 b 보다 나은 칸인지 (forget 안인 것 먼저, 같으면 있던 시간이 긴 것)
func (h *History) better(a, b histOrigin, now uint32) bool {
	ain, bin := a.Last+h.Forget >= now, b.Last+h.Forget >= now
	if ain != bin {
		return ain
	}
	return a.Hours > b.Hours
}

// dup : as 가 list 에 있음
func dup(list []uint32, as uint32) bool {
	for _, x := range list {
		if x == as {
			return true
		}
	}
	return false
}

// MarkHeld : 시가 바뀔 때. 지금 있는 경로 모두 이번 시에 있었음. 센 경로 수
func (h *History) MarkHeld(now uint32) int {
	n := 0
	for id := range h.ents {
		for i := range h.ents[id].o {
			if o := &h.ents[id].o[i]; o.First != 0 && o.Held > 0 {
				o.mark(now, h.Forget)
				n++
			}
		}
	}
	return n
}

// Expire : 지금 없고 마지막으로 본 시가 before 보다 오래된 origin 을 지움 (다 지워지면 prefix 도). 지운 origin 수
func (h *History) Expire(before uint32) int {
	n := 0
	for id := range h.ents {
		e := &h.ents[id]
		if !e.used {
			continue
		}
		left := 0
		for i := range e.o {
			o := &e.o[i]
			if o.First != 0 && o.Held == 0 && o.Last < before {
				*o = histOrigin{}
				n++
			}
			if o.First != 0 {
				left++
			}
		}
		if left == 0 { // 가진 peer 가 없으니 cur 가 이 번호를 가리키지 않음 = 다시 써도 됨
			delete(h.ids[e.f], e.k)
			h.nlen[e.f][e.k.bits]--
			e.used = false
			h.free = append(h.free, uint32(id))
		}
	}
	return n
}

// Save : gzip TSV 로 (.tmp 뒤 이름 바꾸기)
func (h *History) Save(path string) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(f)
	w := bufio.NewWriterSize(z, 1<<20)
	fmt.Fprintf(w, "# since-hour %d\n", h.Since)
	for _, e := range h.ents {
		if !e.used {
			continue
		}
		p := keyPrefix(int(e.f), int(e.k.bits), e.k.a)
		for _, o := range e.o {
			if o.First != 0 {
				fmt.Fprintf(w, "%v\t%d\t%d\t%d\t%d\t%d\n", p, o.Origin, o.First, o.Last, o.Hours, o.firstAt())
			}
		}
	}
	err = w.Flush()
	if e := z.Close(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// LoadHistory : Save 한 파일 (없으면 지금부터 새로). 틀린 줄은 셈
func LoadHistory(path string, now uint32) (*History, int, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return NewHistory(now), 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, 0, err
	}
	h, bad, unit := NewHistory(now), 0, uint64(1)
	sc := bufio.NewScanner(z)
	for sc.Scan() {
		line := sc.Text()
		if s, ok := strings.CutPrefix(line, "# since-hour "); ok {
			if n, err := strconv.ParseUint(s, 10, 32); err == nil {
				h.Since = uint32(n)
			}
			continue
		}
		if s, ok := strings.CutPrefix(line, "# since "); ok { // 처음 판 = 일 단위
			if n, err := strconv.ParseUint(s, 10, 32); err == nil {
				h.Since, unit = uint32(n*24), 24
			}
			continue
		}
		if !h.loadLine(line, unit) {
			bad++
		}
	}
	return h, bad, sc.Err()
}

// loadLine : prefix \t origin \t 처음 \t 마지막 \t 있던 시 수.
// 처음 판 (unit = 24, 4 칸 = add 를 본 날만 있음) 은 날 -> 시, 있던 시 = 1 (얼마나 있었는지 모름 = 새로 셈)
func (h *History) loadLine(line string, unit uint64) bool {
	c := strings.Split(line, "\t")
	if (unit == 1 && len(c) != 5 && len(c) != 6) || (unit != 1 && len(c) != 4) { // 6 칸 = 11-27 처음 본 초
		return false
	}
	p, err := netip.ParsePrefix(c[0])
	o, e1 := strconv.ParseUint(c[1], 10, 32)
	first, e2 := strconv.ParseUint(c[2], 10, 32)
	last, e3 := strconv.ParseUint(c[3], 10, 32)
	if err != nil || e1 != nil || e2 != nil || e3 != nil || first == 0 || last < first {
		return false
	}
	hours := uint64(1)
	if unit == 1 {
		n, err := strconv.ParseUint(c[4], 10, 16)
		if err != nil || n == 0 {
			return false
		}
		hours = n
	} else {
		first, last = last*unit, last*unit
	}
	f, k := histKeyOf(p)
	id, ok := h.add(f, k)
	if !ok {
		return false
	}
	e := &h.ents[id]
	slot, fresh := e.slotFor(uint32(o))
	if slot < 0 || !fresh || e.o[slot].First != 0 { // 같은 origin 이 두 번 / 칸이 다 참
		return false
	}
	at := uint64(0)
	if len(c) == 6 {
		if at, err = strconv.ParseUint(c[5], 10, 32); err != nil || at/3600 != first { // 처음 본 초는 First 시 안
			at = 0
		}
	}
	e.o[slot] = histOrigin{Origin: uint32(o), First: uint32(first), Last: uint32(last), Hours: uint16(hours), FirstAt: uint32(at)}
	return true
}
