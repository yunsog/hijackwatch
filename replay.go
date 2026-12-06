// SPDX-License-Identifier: Apache-2.0

package main

// replay.go : 표본 재생 모드 (-replay <kafka_dump 파일>)
//
// 봉수대 kafka_dump 파일 (unicast_prefix 토픽, .gz 가능) 을 처음부터 끝까지 판정하고
// 셈 + 의심 목록 ((prefix, origin) 묶음) 을 냄. 줄 파서 / 판정 시험과 처리 속도 측정용.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// replayStat : 셈
type replayStat struct {
	msgs, lines, bad, add, del, skip, close, judged int
	dflt                                            int // 버린 default route 줄
	watch, white                                    int
	rov                                             [4]int
	level                                           map[string]int
	firstErr                                        []string
}

// suspect : 의심 묶음 하나 ((prefix, origin))
type suspect struct {
	key     prefixKey
	v       Verdict
	n       int    // 본 줄 수
	first   string // 처음 본 시각
	routers map[string]bool
}

type replayer struct {
	j      *Judge
	es     *Events
	st     replayStat
	sus    map[prefixKey]*suspect
	buf    []string
	opened int
	closed map[string]int // 닫은 까닭별 수
}

// runReplay : 파일 하나 재생 -> 셈은 stderr, 의심 목록은 out
func runReplay(j *Judge, path string, out io.Writer) error {
	rp := &replayer{j: j, es: NewEvents(), sus: map[prefixKey]*suspect{}, buf: make([]string, 0, maxFields), closed: map[string]int{}}
	rp.st.level = map[string]int{}
	rp.es.MinLevel = j.cfg.EventLevel
	rp.es.OnOpen = func(*Event) { rp.opened++ }
	rp.es.OnClose = func(e *Event) { why, _, _ := strings.Cut(e.EndWhy, ":"); rp.closed[why]++ } // recv:<AS> 는 recv 로 셈
	t0 := time.Now()
	err := ReadDump(path, func(kind, body string) error {
		rp.st.msgs++
		switch kind {
		case "unicast_prefix":
			EachLine(body, rp.line)
		case "peer":
			EachLine(body, rp.peerLine)
		case "router":
			EachLine(body, rp.routerLine)
		}
		return nil
	})
	sec := time.Since(t0).Seconds()
	rp.printStat(os.Stderr, sec)
	if err != nil {
		return err
	}
	return rp.writeSuspects(out)
}

// line : unicast_prefix 줄 하나
func (rp *replayer) line(line string) {
	rp.st.lines++
	r, err := ParseRoute(line, rp.buf)
	if err != nil {
		rp.st.bad++
		if len(rp.st.firstErr) < 5 {
			rp.st.firstErr = append(rp.st.firstErr, fmt.Sprintf("%v : %.120s", err, line))
		}
		return
	}
	if r.Prefix.Bits() == 0 { // default route 는 버림 (상주 모드와 같음)
		rp.st.dflt++
		return
	}
	if r.Add {
		rp.st.add++
	} else {
		rp.st.del++
	}
	v := rp.j.Check(&r)
	if r.Add {
		rp.es.Route(&r, &v)
	} else {
		rp.es.Withdraw(&r)
	}
	switch v.Kind {
	case JudgeSkip:
		if r.Add {
			rp.st.skip++
		}
		return
	case JudgeClose:
		rp.st.close++
		return
	}
	rp.st.judged++
	rp.st.rov[v.ROV]++
	if v.Watch != nil {
		rp.st.watch++
	}
	if v.White != nil {
		rp.st.white++
	}
	lv := v.Level()
	if lv == "" && v.Watch == nil {
		return
	}
	rp.st.level[lv]++
	rp.keep(&r, v)
}

// peerLine : peer 줄 (down 이면 그 router + peer 의 열린 건을 닫음)
func (rp *replayer) peerLine(line string) {
	e, err := ParsePeer(line, rp.buf)
	if err == nil && !e.Up {
		rp.es.PeerDown(e.Router, e.PeerIP, e.Time)
	}
}

// routerLine : router 줄 (term 이면 그 router 의 열린 건을 닫음)
func (rp *replayer) routerLine(line string) {
	e, err := ParseRouter(line, rp.buf)
	if err == nil && !e.Init {
		rp.es.RouterDown(e.Router, e.Time)
	}
}

// keep : 의심 묶음에 더함
func (rp *replayer) keep(r *Route, v Verdict) {
	k := prefixKey{r.Prefix, r.Origin}
	s := rp.sus[k]
	if s == nil {
		s = &suspect{key: k, v: v, first: r.Time, routers: map[string]bool{}}
		rp.sus[k] = s
	}
	s.n++
	s.routers[r.Router.String()+" "+r.PeerIP.String()] = true
}

// printStat : 셈 출력
func (rp *replayer) printStat(w io.Writer, sec float64) {
	st := &rp.st
	fmt.Fprintf(w, "messages %d, lines %d (add %d, del %d, parse failures %d), %.1f s, %.0f lines/s\n",
		st.msgs, st.lines, st.add, st.del, st.bad, sec, float64(st.lines)/sec)
	fmt.Fprintf(w, "in add : skipped internal routes %d, blackhole %d, judged %d (default route dropped %d lines)\n", st.skip, st.close, st.judged, st.dflt)
	fmt.Fprintf(w, "RPKI : not-found %d, valid %d, invalid-as %d, invalid-length %d\n", st.rov[0], st.rov[1], st.rov[2], st.rov[3])
	fmt.Fprintf(w, "watch rules %d lines (exceptions %d), grade high %d / mid %d / low %d, groups (prefix, origin) %d\n",
		st.watch, st.white, st.level["high"], st.level["mid"], st.level["low"], len(rp.sus))
	fmt.Fprintf(w, "suspicious cases (prefix, router, peer) : opened %d, closed %v, open at end %d\n", rp.opened, rp.closed, rp.es.Len())
	for _, e := range st.firstErr {
		fmt.Fprintln(w, "  parse failures :", e)
	}
}

// writeSuspects : 의심 묶음을 점수 높은 순으로 (탭 구분)
func (rp *replayer) writeSuspects(out io.Writer) error {
	list := make([]*suspect, 0, len(rp.sus))
	for _, s := range rp.sus {
		list = append(list, s)
	}
	sort.Slice(list, func(a, b int) bool {
		if list[a].v.Score != list[b].v.Score {
			return list[a].v.Score > list[b].v.Score
		}
		return list[a].key.Prefix.String() < list[b].key.Prefix.String()
	})
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "# score\tgrade\twatch\tprefix\torigin\tlines\trouters/peers\tfirst (UTC)\treason")
	for _, s := range list {
		watch := "-"
		if s.v.Watch != nil {
			watch = "W"
			if s.v.White != nil {
				watch = "W(exception)"
			}
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%v\tAS%d\t%d\t%d\t%s\t", s.v.Score, s.v.Level(), watch, s.key.Prefix, s.key.Origin, s.n, len(s.routers), s.first)
		for i, r := range s.v.Reasons {
			if i > 0 {
				w.WriteString(" / ")
			}
			w.WriteString(r.Text)
		}
		w.WriteString("\n")
	}
	return w.Flush()
}
