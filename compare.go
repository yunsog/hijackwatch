// SPDX-License-Identifier: Apache-2.0

package main

// compare.go : 기존 nms hijack.mon 의 열린 경보와 hijackwatch 의 열린 감시 대역 건을 나란히 비교 (-compare, 대체 전 확인용)
//
//   hijackwatch -compare <기존.tsv> [-events /var/lib/hijackwatch/events.json]
// 기존.tsv = hijacked / hijacked6 의 열린 행 (time_end IS NULL), 한 줄 :
//   prefix/len \t origin \t router \t peer_ip \t white(0/1) \t time_update (이 서버 시각 "2006-01-02 15:04:05")
//   (만드는 법 = 기존 DB 에서 읽기만. nms 코드를 쓰므로 이 저장소 밖 : docs/manual.md 10 장)
// 열쇠 = (prefix, router, peer) : hijackwatch 의 의심 건 단위와 같음. 감시 대역 건 (watch) 만 비교 (기존 툴은 감시 대역만 봄).
// 기존에만 있는 행은 마지막 갱신 시각으로 나눔 : 기존 툴은 같은 peer 에서 정상 경로가 다시 와도 닫지 않아 오래된 행이 남음 (decisions 12).

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// oldRow : 기존 열린 행 하나
type oldRow struct {
	key    evKey
	origin string
	white  bool
	update time.Time
}

// readOldRows : 기존.tsv 읽기 (틀린 줄은 셈)
func readOldRows(path string) (map[evKey]oldRow, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	rows, bad := map[evKey]oldRow{}, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		if len(c) < 6 {
			bad++
			continue
		}
		p, e1 := netip.ParsePrefix(c[0])
		r, e2 := netip.Addr{}, error(nil) // router 빈칸 = 10-29 ~ 30 openbmpd 때 남은 행 (기존에만 있는 것으로 셈)
		if c[2] != "" {
			r, e2 = netip.ParseAddr(c[2])
		}
		peer, e3 := netip.ParseAddr(c[3])
		t, e4 := time.ParseInLocation("2006-01-02 15:04:05", c[5], time.Local)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			bad++
			continue
		}
		k := evKey{p.Masked(), r.Unmap(), peer.Unmap()}
		rows[k] = oldRow{key: k, origin: c[1], white: c[4] == "1", update: t}
	}
	return rows, bad, sc.Err()
}

// runCompare : 비교 결과를 w 에
func runCompare(oldPath, eventsPath string, w io.Writer) error {
	old, bad, err := readOldRows(oldPath)
	if err != nil {
		return err
	}
	es, ebad, err := LoadEvents(eventsPath)
	if err != nil {
		return err
	}
	cur := map[evKey]*Event{}
	for _, e := range es.Open() {
		if e.Watch {
			cur[e.key()] = e
		}
	}
	fmt.Fprintf(w, "legacy open rows %d (bad lines %d, whitelisted %d), hijackwatch open intensive-watch cases %d (whitelisted %d, all open cases %d, bad lines %d)\n",
		len(old), bad, countOld(old, true), len(cur), countNew(cur, true), es.Len(), ebad)

	var both, onlyOld, onlyNew []evKey
	whiteDiff := 0
	for k, o := range old {
		if e, ok := cur[k]; ok {
			both = append(both, k)
			if e.White != o.white {
				whiteDiff++
			}
		} else {
			onlyOld = append(onlyOld, k)
		}
	}
	for k := range cur {
		if _, ok := old[k]; !ok {
			onlyNew = append(onlyNew, k)
		}
	}
	fmt.Fprintf(w, "both %d (whitelist status differs %d), legacy only %d, hijackwatch only %d\n", len(both), whiteDiff, len(onlyOld), len(onlyNew))
	fmt.Fprintf(w, "not whitelisted (mail targets) : legacy %d, hijackwatch %d\n", len(old)-countOld(old, true), len(cur)-countNew(cur, true))

	fmt.Fprintln(w, "\nLast update of legacy-only rows :")
	ages := map[string]int{}
	for _, k := range onlyOld {
		ages[ageBucket(time.Since(old[k].update))]++
	}
	for _, b := range []string{"within 1 hour", "within 1 day", "within 7 days", "over 7 days"} {
		fmt.Fprintf(w, "  %-10s %d\n", b, ages[b])
	}
	fmt.Fprintln(w, "\nLegacy only (10 most recently updated) :")
	sort.Slice(onlyOld, func(a, b int) bool { return old[onlyOld[a]].update.After(old[onlyOld[b]].update) })
	for _, k := range onlyOld[:min(10, len(onlyOld))] {
		o := old[k]
		router := k.Router.String()
		if !k.Router.IsValid() {
			router = "(blank)"
		}
		fmt.Fprintf(w, "  %v AS%s router %s peer %v whitelisted %v updated %s\n", k.Prefix, o.origin, router, k.Peer, o.white, o.update.Format("01-02 15:04"))
	}
	fmt.Fprintln(w, "\nhijackwatch only (10) :")
	sort.Slice(onlyNew, func(a, b int) bool { return cur[onlyNew[a]].ID < cur[onlyNew[b]].ID })
	for _, k := range onlyNew[:min(10, len(onlyNew))] {
		e := cur[k]
		fmt.Fprintf(w, "  %v AS%d router %v peer %v whitelisted %v first %s : %s\n", k.Prefix, e.Origin, k.Router, k.Peer, e.White, localTime(e.First), strings.Join(e.Reasons, " / "))
	}
	return nil
}

func countOld(m map[evKey]oldRow, white bool) int {
	n := 0
	for _, o := range m {
		if o.white == white {
			n++
		}
	}
	return n
}

func countNew(m map[evKey]*Event, white bool) int {
	n := 0
	for _, e := range m {
		if e.White == white {
			n++
		}
	}
	return n
}

// ageBucket : 지난 시간 -> 구간 이름
func ageBucket(d time.Duration) string {
	switch {
	case d < time.Hour:
		return "within 1 hour"
	case d < 24*time.Hour:
		return "within 1 day"
	case d < 7*24*time.Hour:
		return "within 7 days"
	}
	return "over 7 days"
}
