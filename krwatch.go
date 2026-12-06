// SPDX-License-Identifier: Apache-2.0

package main

// krwatch.go : 국내 할당 목록 (KISA) -> 집중 감시 대역 (구분 7 국내) 줄 만들기 (decisions 26)
//
//   hijackwatch -kr-watch data/kr_ipv4.tsv,data/kr_ipv6.tsv [-kr-move 3:v6:64511] -o kr.tsv
//
// 지금 감시 목록 (DB, 없으면 [watch] file) 과 이력 (state/hist.tsv.gz = 지금 BGP 경로) 을 읽어,
// 기존 등록 대역에 덮이지 않는 국내 할당만 새 줄로 :
//   기준선 = 할당 안의 지금 경로 prefix 마다 그 origin (여럿이면 줄 여럿 = 같은 prefix 여러 AS 허용)
//   할당   = 할당마다 한 줄 (AS = 할당 안 가장 많은 origin, 없으면 그 기관의 국내 경로 전체에서, 그것도 없으면 0 = 무엇이 광고되든 경보)
// -kr-move 구분:v4|v6|all[:버릴 AS,..] = 기존 줄 중 그 구분 + 주소 종류인 것을 구분 7 로 옮김 (del 줄 + 같은 AS 로 reg 줄).
//   버릴 AS (예 : 다른 구분에 임시 AS 로 넣었던 국내 IPv6) 의 줄은 다시 넣지 않고 기준선 / 할당 줄로 채움.
// 결과 파일 = 감시 목록 꼴 (reg / del 줄) -> -import-watch 로 DB 에 넣음. 기존 등록 점검은 <파일>.review.tsv.

import (
	"bufio"
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const krCategory = 7 // 새 구분 "국내"

// krAlloc : 국내 할당 하나 (IPv4 범위는 CIDR 여럿으로 나눔)
type krAlloc struct {
	Prefix netip.Prefix
	Org    string // 기관명
	Date   string // 할당일
}

// krLine : 결과 한 줄
type krLine struct {
	Kind   string // reg / del
	Prefix netip.Prefix
	AS     uint32
	Cat    int
	Descr  string
}

// krInput : 만들기에 쓰는 것 (시험에서 바로 채움)
type krInput struct {
	Allocs []krAlloc
	Reg    []WatchEntry       // 지금 reg 줄 모두
	Routes map[prefixKey]bool // 지금 BGP 경로 (prefix, origin)
	Move   krMove
}

// krResult : 만든 줄 + 점검 + 셈
type krResult struct {
	Lines  []krLine
	Review []string // 점검 줄 (TSV)
	Stat   map[string]int
}

// runKRWatch : -kr-watch
func runKRWatch(conf, lists, move, out string) error {
	if out == "" {
		return fmt.Errorf("-o output file is required")
	}
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	in := krInput{}
	for _, f := range strings.Split(lists, ",") {
		a, err := readKRList(strings.TrimSpace(f))
		if err != nil {
			return err
		}
		in.Allocs = append(in.Allocs, a...)
	}
	if in.Move, err = parseKRMove(move); err != nil {
		return err
	}
	if in.Reg, err = currentReg(cfg); err != nil {
		return err
	}
	if in.Routes, err = currentRoutes(filepath.Join(cfg.StateDir, "hist.tsv.gz")); err != nil {
		return err
	}
	res := buildKRWatch(in)
	if err := writeKRLines(out, res.Lines); err != nil {
		return err
	}
	if err := os.WriteFile(out+".review.tsv", []byte("check\tprefix\tAS\tcategory\tdescription\tnote\n"+strings.Join(res.Review, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	logf("domestic allocations %d (CIDR), current reg rows %d, current routes %d", len(in.Allocs), len(in.Reg), len(in.Routes))
	logf("new rows : baseline %d, allocation %d (AS 0 = %d), moved %d (rows to delete %d) -> %s", res.Stat["base"], res.Stat["alloc"], res.Stat["alloc0"], res.Stat["moved"], res.Stat["del"], out)
	logf("domestic routes : inside existing reg %d, newly covered %d, wider than allocation (not covered) %d", res.Stat["covered"], res.Stat["new"], res.Stat["wide"])
	logf("domestic routes not allowed by origin alone after import (may pass via AS_PATH = upper bound) : total %d, of which newly covered %d", res.Stat["alarm"], res.Stat["alarm-new"])
	logf("existing registration check : same prefix multiple ASes %d, outside KISA %d, partly KISA %d, no current route %d -> %s.review.tsv",
		res.Stat["r-dup"], res.Stat["r-notkr"], res.Stat["r-part"], res.Stat["r-noroute"], out)
	return nil
}

// readKRList : KISA 목록 (첫 줄 머리). IPv4 = 기관명 영문 시작 끝 개수 할당일, IPv6 = 기관명 영문 시작 /길이 개수 할당일
func readKRList(path string) ([]krAlloc, error) {
	var out []krAlloc
	var perr error
	n := 0
	err := eachLine(path, func(line string) {
		n++
		if n == 1 || perr != nil || strings.TrimSpace(line) == "" {
			return
		}
		f := strings.Split(line, "\t")
		if len(f) < 6 {
			perr = fmt.Errorf("%s:%d : column count %d", path, n, len(f))
			return
		}
		ps, err := krPrefixes(strings.TrimSpace(f[2]), strings.TrimSpace(f[3]))
		if err != nil {
			perr = fmt.Errorf("%s:%d : %v", path, n, err)
			return
		}
		for _, p := range ps {
			out = append(out, krAlloc{p, strings.TrimSpace(f[0]), strings.TrimSpace(f[5])})
		}
	})
	if err == nil {
		err = perr
	}
	return out, err
}

// krPrefixes : (시작, 끝 주소) 또는 (시작, "/길이") -> CIDR
func krPrefixes(start, end string) ([]netip.Prefix, error) {
	a, err := netip.ParseAddr(start)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(end, "/") {
		l, err := strconv.Atoi(end[1:])
		if err != nil {
			return nil, err
		}
		p, err := a.Prefix(l)
		return []netip.Prefix{p}, err
	}
	b, err := netip.ParseAddr(end)
	if err != nil || !a.Is4() || !b.Is4() || b.Less(a) {
		return nil, fmt.Errorf("IPv4 range %s - %s", start, end)
	}
	return rangeToCIDR4(a, b), nil
}

// rangeToCIDR4 : IPv4 범위 -> 가장 적은 CIDR 들
func rangeToCIDR4(a, b netip.Addr) []netip.Prefix {
	lo, hi := u32(a), u32(b)
	var out []netip.Prefix
	for {
		size := bits.TrailingZeros32(lo) // lo 에서 시작할 수 있는 가장 큰 블록
		if lo == 0 {
			size = 32
		}
		for size > 0 && uint64(lo)+(1<<size)-1 > uint64(hi) {
			size--
		}
		out = append(out, netip.PrefixFrom(addr4(lo), 32-size))
		next := uint64(lo) + 1<<size
		if next > uint64(hi) {
			return out
		}
		lo = uint32(next)
	}
}

func u32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
func addr4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// krMove : -kr-move (Cat 0 = 없음)
type krMove struct {
	Cat  int
	Fam  int // 0 = 모두, 4, 6
	Drop map[uint32]bool
}

// match : 옮길 줄인지
func (m krMove) match(e WatchEntry) bool {
	return m.Cat != 0 && e.Category == m.Cat && (m.Fam == 0 || m.Fam == family(e.Prefix))
}

// parseKRMove : "3:v6:64511,1234" -> krMove. 빈 글 = 없음
func parseKRMove(s string) (krMove, error) {
	var m krMove
	if s == "" {
		return m, nil
	}
	f := strings.Split(s, ":")
	cat, err := strconv.Atoi(f[0])
	if err != nil || cat <= 0 || len(f) < 2 || len(f) > 3 {
		return m, fmt.Errorf("-kr-move %q : category:v4|v6|all[:AS to drop,..] form (e.g. 3:v6:64511)", s)
	}
	m.Cat, m.Drop = cat, map[uint32]bool{}
	switch f[1] {
	case "v4":
		m.Fam = 4
	case "v6":
		m.Fam = 6
	case "all":
	default:
		return m, fmt.Errorf("-kr-move %q : address family %q (v4 / v6 / all)", s, f[1])
	}
	if len(f) == 3 {
		for _, a := range strings.Split(f[2], ",") {
			as, err := parseAS(strings.TrimSpace(a))
			if err != nil {
				return m, fmt.Errorf("-kr-move %q : %v", s, err)
			}
			m.Drop[as] = true
		}
	}
	return m, nil
}

// currentReg : 지금 reg 줄 모두 (DB 를 쓰면 DB, 아니면 [watch] file). id / 줄 순서
func currentReg(cfg *Config) ([]WatchEntry, error) {
	var w *Watch
	var err error
	if cfg.DB.Host != "" {
		db, e := openDB(cfg.DB)
		if e != nil {
			return nil, e
		}
		defer db.Close()
		w, _, err = loadWatchDB(db)
	} else {
		w, err = LoadWatch(cfg.WatchFile)
	}
	if err != nil {
		return nil, err
	}
	var out []WatchEntry
	w.reg.All(func(_ netip.Prefix, e WatchEntry) { out = append(out, e) })
	slices.SortFunc(out, func(a, b WatchEntry) int { return cmp.Compare(a.Line, b.Line) })
	return out, nil
}

// currentRoutes : 이력에서 지금 경로 (마지막 시 -1 안에 있던 (prefix, origin)). Held 는 파일에 없으므로 시각으로 셈
func currentRoutes(path string) (map[prefixKey]bool, error) {
	h, _, err := LoadHistory(path, hourOf(time.Now()))
	if err != nil {
		return nil, err
	}
	var last uint32
	for _, e := range h.ents {
		for _, o := range e.o {
			last = max(last, o.Last)
		}
	}
	out := map[prefixKey]bool{}
	for _, e := range h.ents {
		if !e.used {
			continue
		}
		for _, o := range e.o {
			if o.First != 0 && o.Last+1 >= last {
				out[prefixKey{keyPrefix(int(e.f), int(e.k.bits), e.k.a), o.Origin}] = true
			}
		}
	}
	return out, nil
}

// buildKRWatch : 새 줄 + 점검 (파일 / DB 없이 = 시험 가능)
func buildKRWatch(in krInput) krResult {
	res := krResult{Stat: map[string]int{}}
	var keep PfxTable[WatchEntry] // 남는 기존 reg
	for _, e := range in.Reg {
		if !in.Move.match(e) {
			keep.Add(e.Prefix, e)
			continue
		}
		res.Lines = append(res.Lines, krLine{"del", e.Prefix, e.AS, e.Category, e.Descr})
		res.Stat["del"]++
		if !in.Move.Drop[e.AS] { // 같은 AS 로 구분 7 에
			res.Lines = append(res.Lines, krLine{"reg", e.Prefix, e.AS, krCategory, e.Descr})
			res.Stat["moved"]++
		}
	}
	var alloc PfxTable[int] // prefix -> in.Allocs 번호
	for i, a := range in.Allocs {
		alloc.Add(a.Prefix, i)
	}
	byAlloc, byOrg, base := krBaseline(in, &keep, &alloc, res.Stat)
	res.Lines = append(res.Lines, base...)
	res.Lines = append(res.Lines, krAllocLines(in, &keep, byAlloc, byOrg, base, res.Stat)...)
	res.Stat["alarm"], res.Stat["alarm-new"] = krAlarms(in, &keep, &alloc, res.Lines)
	res.Review = krReview(in, &keep, &alloc, res.Stat)
	return res
}

// allocOf : p 를 덮는 국내 할당 번호 (없으면 -1)
func allocOf(t *PfxTable[int], p netip.Prefix) int {
	q, ok := t.Longest(p)
	if !ok {
		return -1
	}
	i := -1
	t.Each(q, func(v int) bool { i = v; return false })
	return i
}

// krBaseline : 기존 reg 밖 국내 경로마다 기준선 줄. 할당별 / 기관별 origin 셈도 돌려줌
func krBaseline(in krInput, keep *PfxTable[WatchEntry], alloc *PfxTable[int], st map[string]int) (map[int]map[uint32]int, map[string]map[uint32]int, []krLine) {
	byAlloc, byOrg := map[int]map[uint32]int{}, map[string]map[uint32]int{}
	starts := make([]netip.Addr, len(in.Allocs))
	for i, a := range in.Allocs {
		starts[i] = a.Prefix.Masked().Addr()
	}
	slices.SortFunc(starts, func(a, b netip.Addr) int { return a.Compare(b) })
	var out []krLine
	for _, k := range sortedRoutes(in.Routes) {
		i := allocOf(alloc, k.Prefix)
		if i < 0 {
			if krOverlapsAny(starts, k.Prefix) {
				st["wide"]++
			}
			continue
		}
		a := in.Allocs[i]
		addCount(byOrg, a.Org, k.Origin) // 기관 대표 AS 는 기존 reg 안 경로까지 셈
		if _, ok := keep.Longest(k.Prefix); ok {
			st["covered"]++
			continue
		}
		addCount(byAlloc, i, k.Origin)
		out = append(out, krLine{"reg", k.Prefix, k.Origin, krCategory, a.Org})
		st["new"]++
		st["base"]++
	}
	return byAlloc, byOrg, out
}

// krAllocLines : 기존 reg 에 덮이지 않는 할당마다 한 줄 (기준선과 같은 (prefix, AS) 는 뺌)
func krAllocLines(in krInput, keep *PfxTable[WatchEntry], byAlloc map[int]map[uint32]int, byOrg map[string]map[uint32]int, base []krLine, st map[string]int) []krLine {
	have := map[prefixKey]bool{}
	for _, l := range base {
		have[prefixKey{l.Prefix, l.AS}] = true
	}
	var out []krLine
	for i, a := range in.Allocs {
		if _, ok := keep.Longest(a.Prefix); ok {
			continue
		}
		as, ok := topOrigin(byAlloc[i])
		if !ok {
			as, _ = topOrigin(byOrg[a.Org]) // 없으면 0
		}
		if have[prefixKey{a.Prefix, as}] {
			continue
		}
		if as == 0 {
			st["alloc0"]++
		}
		out = append(out, krLine{"reg", a.Prefix, as, krCategory, a.Org})
		st["alloc"]++
	}
	return out
}

// krAlarms : 새 줄을 넣은 뒤 국내 경로 중 origin 만으로는 허용되지 않는 수 (AS_PATH 로 통과할 수 있으니 상한).
// all = 국내 전체, fresh = 기존 reg 밖 (새로 덮은) 경로만
func krAlarms(in krInput, keep *PfxTable[WatchEntry], alloc *PfxTable[int], lines []krLine) (all, fresh int) {
	w := &Watch{}
	keep.All(func(p netip.Prefix, e WatchEntry) { w.reg.Add(p, e) })
	for _, l := range lines {
		if l.Kind == "reg" {
			w.reg.Add(l.Prefix, WatchEntry{Prefix: l.Prefix, AS: l.AS, Category: l.Cat})
		}
	}
	for k := range in.Routes {
		if allocOf(alloc, k.Prefix) < 0 {
			continue
		}
		if _, found, ok := w.Match(k.Prefix, k.Origin, ""); found && !ok {
			all++
			if _, old := keep.Longest(k.Prefix); !old {
				fresh++
			}
		}
	}
	return all, fresh
}

// krReview : 기존 reg 점검 줄 (같은 prefix 여러 AS, KISA 밖, 일부만 KISA, 지금 경로 없음)
func krReview(in krInput, keep *PfxTable[WatchEntry], alloc *PfxTable[int], st map[string]int) []string {
	routes := map[netip.Prefix]int{} // reg prefix -> 그 아래 지금 경로 수 (가장 긴 reg 기준)
	for k := range in.Routes {
		if q, ok := keep.Longest(k.Prefix); ok {
			routes[q]++
		}
	}
	perPfx := map[netip.Prefix][]WatchEntry{}
	keep.All(func(p netip.Prefix, e WatchEntry) { perPfx[p] = append(perPfx[p], e) })
	var out []string
	row := func(kind string, e WatchEntry, note string) {
		out = append(out, fmt.Sprintf("%s\t%v\t%d\t%d\t%s\t%s", kind, e.Prefix, e.AS, e.Category, e.Descr, note))
		st["r-"+kind]++
	}
	for _, e := range in.Reg {
		if in.Move.match(e) {
			continue
		}
		if es := perPfx[e.Prefix]; len(es) > 1 && es[0].Line == e.Line {
			row("dup", e, fmt.Sprintf("%d rows for this prefix (all allowed since 11-25)", len(es)))
		}
		switch cov := krCoverage(alloc, in.Allocs, e.Prefix); {
		case cov == 0:
			row("notkr", e, "not in the KISA list (direct APNIC allocation / overseas)")
		case cov < 1:
			row("part", e, fmt.Sprintf("%.0f %% inside KISA", cov*100))
		}
		if routes[e.Prefix] == 0 {
			row("noroute", e, "no route for this range in BGP now")
		}
	}
	return out
}

// krCoverage : reg prefix 중 국내 할당 안인 비율 (0 ~ 1)
func krCoverage(alloc *PfxTable[int], allocs []krAlloc, p netip.Prefix) float64 {
	if allocOf(alloc, p) >= 0 {
		return 1
	}
	var in, all float64 = 0, prefixSize(p)
	for _, a := range allocs {
		if p.Bits() < a.Prefix.Bits() && p.Contains(a.Prefix.Addr()) {
			in += prefixSize(a.Prefix)
		}
	}
	return in / all
}

// krOverlapsAny : p 안에 국내 할당이 있는지 (할당보다 넓은 경로). starts = 할당 시작 주소 (정렬, 할당끼리 안 겹침)
func krOverlapsAny(starts []netip.Addr, p netip.Prefix) bool {
	i, _ := slices.BinarySearchFunc(starts, p.Masked().Addr(), func(a, b netip.Addr) int { return a.Compare(b) })
	return i < len(starts) && p.Contains(starts[i])
}

// prefixSize : 주소 수 (2^(길이 차)). IPv6 는 /64 단위로 셈 (넘침 막기)
func prefixSize(p netip.Prefix) float64 {
	n := 32 - p.Bits()
	if p.Addr().Is6() {
		n = max(0, 64-p.Bits())
	}
	return float64(uint64(1) << n)
}

func addCount[K comparable](m map[K]map[uint32]int, k K, as uint32) {
	if m[k] == nil {
		m[k] = map[uint32]int{}
	}
	m[k][as]++
}

// topOrigin : 가장 많은 origin (같으면 작은 번호)
func topOrigin(m map[uint32]int) (uint32, bool) {
	var best uint32
	n := 0
	for as, c := range m {
		if c > n || (c == n && as < best) {
			best, n = as, c
		}
	}
	return best, n > 0
}

// sortedRoutes : 결과 파일 순서를 고정 (prefix, origin)
func sortedRoutes(m map[prefixKey]bool) []prefixKey {
	out := make([]prefixKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b prefixKey) int {
		return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()), cmp.Compare(a.Origin, b.Origin))
	})
	return out
}

// writeKRLines : 감시 목록 꼴 (reg / del <TAB> prefix <TAB> AS <TAB> 구분 <TAB> 설명)
func writeKRLines(path string, lines []krLine) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "# hijackwatch -kr-watch %s : reg = rows to add, del = rows to delete (-import-watch loads into DB)\n", time.Now().Format("2006-01-02 15:04"))
	for _, l := range lines {
		fmt.Fprintf(w, "%s\t%v\t%d\t%d\t%s\n", l.Kind, l.Prefix, l.AS, l.Cat, l.Descr)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
