// SPDX-License-Identifier: Apache-2.0

package main

// judge.go : 경로 하나 -> 의심 점수 + 근거 (docs/plan.md 3 장)
//
// 근거 : 감시 목록 (기존 hijack.mon 규칙) + RPKI + IRR + 과거 BGP (이력). 현재 BGP (MOAS / 퍼짐) 는 4 단계.
// 네트워크 / 디스크를 쓰지 않음 (메모리 표만) -> 줄마다 불러도 됨.
// 점수는 처음 값 (상수). 4 단계에서 오탐을 보고 설정 파일로 옮겨 조정.

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 근거별 점수
const (
	scoreWatch      = 100  // 감시 대역 오류 : 등록 대역 안인데 origin 도 AS_PATH 도 등록 AS 아님 (등록 AS 가 맞으면 근거 없음 = 0)
	scoreWhite      = -100 // White List (예외) : 감시 대역 오류를 지움 (11-26 사용자, 전에는 0 = 메일만 안 함)
	scoreInvalidAS  = 80   // RPKI invalid : origin 다름
	scoreInvalidLen = 60   // RPKI invalid : maxLength 초과 (하위 prefix). 11-27 사용자 : 70 -> 60
	scoreValid      = -50  // RPKI valid : ROA 가 이 origin 을 허락

	// IRR (RPKI 값과 상관없이 셈 = 11-27 사용자. IRR 은 정답이 없어 RPKI 보다 낮게).
	// 11-26 사용자 : RIR 과 RADB 계열을 가르지 않음 (모두 전의 RIR 값), 같은 prefix / 덮는 prefix 도 가르지 않음 (+40)
	scoreIRRConflict = 50  // 덮는 route 객체가 모두 다른 origin (11-27 사용자 : 40 -> 50)
	scoreIRRMatch    = -20 // route 객체에 이 origin 있음

	// 과거 BGP (11-27 사용자 : Known -60 하나, 짧게 본 경로 + 처음 보는 prefix = Unknown +20, 새 origin +40 -> +200)
	scoreKnown     = -60 // BGP Known : known (기본 24h) 넘게 있던 경로 (하이재킹이었다면 조치되었을 것, 사용자 11-23). 11-27 : L / S 나눔 없앰
	scoreUnknown   = 20  // BGP Unknown : known 미만으로만 봤거나 처음 보는 경로, 지난 hist_days 다른 origin 없음 (또는 RPKI valid)
	scoreNewOrigin = 200 // 11-27 사용자 : 100 -> 200. New Origin : 지난 hist_days 동안 이 prefix 에 다른 origin 이 있었고 이 origin 은 known 미만 (RPKI valid 가 아닐 때)
)

// ASPA 상태별 점수 (aspa.go 상태 순서 : 없음, Valid, Unknown, Invalid). 12-03 = 모두 0 (보이기만, 가중치는 사용자가 정함)
var scoreASPA = [...]int{0, 0, 0, 0}

// 등급. high = 하이제킹 규칙 (hijackRule, 11-27 사용자 : 점수 문턱 70 -> 160 -> 200 대신),
// 규칙 밖은 점수로 mid (70 이상) / low (0 이상, 0 점도 low) / 0 미만 = 의심 아님
const (
	levelMid = 70
	levelLow = 0
)

// 하이제킹 규칙의 RPKI Invalid Length 제외 : 이보다 상세한 경로 (보통 인터넷에서 받아 주는 가장 긴 길이, 11-27 사용자)
const (
	hijackMaxLen4 = 24
	hijackMaxLen6 = 48
)

// 등급 순위 (event_level 문턱 비교)
const (
	rankNone = iota
	rankLow
	rankMid
	rankHigh
)

// 판정 결과 종류
const (
	JudgeSkip  = iota // 보지 않음 (del, 내부 경로)
	JudgeClose        // 열린 건을 닫아야 함 (블랙홀 = del 처럼, 기존 hijack.mon 과 같음)
	JudgeDone         // 판정함 (Score / Reasons)
)

type Reason struct {
	Code  string `json:"code"` // watch / white / rpki-* (ROV) / aspa-* / irr-* / bgp-* / new-origin (화면 짧은 표시 = web.go reasonTag)
	Score int    `json:"score"`
	Text  string `json:"text"`
}

type Verdict struct {
	Kind      int
	Score     int
	Reasons   []Reason
	Watch     *WatchEntry // 집중 감시 대역 규칙에 걸리면 그 등록 줄
	White     *WatchEntry // 예외에 걸리면 그 줄 (경보는 내되 메일 안 함)
	ROV       int         // RPKI ROV 상태 (RovNotFound ...)
	ASPA      int         // ASPA 경로 검증 상태 (AspaNone ..., aspa.go)
	IRR       string      // IRR 근거 : "" (표 없음) / none / match / conflict
	Known     bool        // 과거 BGP : 오래 있던 경로
	NewOrigin bool        // 과거 BGP : New Origin (덮는 prefix 에 다른 origin, checkHist)
	OwnerPath bool        // New Origin 인데 덮는 이력의 다른 origin 이 AS_PATH 에 있음 = 하이제킹 아님 (11-27 사용자)
	ViaOwner  uint32      // 감시 대역 주인 AS 가 AS_PATH 에 있어 허용된 경로면 그 AS (origin 이 주인 자신이면 0, 11-28)
	Hijack    bool        // 하이제킹 규칙에 맞음 = high (hijackRule)
	detail    bool        // 근거 글을 남기는지 (Check 가 정함)
}

type Judge struct {
	cfg   *Config
	watch *Watch
	rpki  *RPKI
	provs map[uint32]bool // ASPA downstream 로 볼 우리 Transit AS (setProviders, 해태 ASPA 가 바뀔 때마다)
	irr   *IRR
	hist  *History
	bh    *Blackholes // 지금 블랙홀로 받은 경로 (상주 모드만, 없으면 nil)
	own   *Blackholes // 지금 감시 대역 주인 AS 를 거쳐 받은 경로 (같은 꼴의 표, 상주 모드만, 11-28)
	live  bool        // 이력의 Held (지금 가진 peer 수) 를 셈 = 상주 모드 (replay 는 안 셈)
	held  bool        // Held 가 지금 테이블과 같음 (스냅숏 끝 / 판 올리기로 이어 받음). 스냅숏 동안은 덜 세어짐 = "이전 origin 사라짐" 을 보지 않음
	prof  judgeProf   // 판정 시간 표본 (상주 모드가 켬)
}

// 판정 시간을 재는 단계 (중요도 순 = docs/score.md)
const (
	profREG = iota
	profBGP
	profRPKI
	profIRR
	profN
)

// judgeProf : 판정 시간 표본 (11-27 사용자 : 덮는 이력 찾기로 느려진 것을 지켜봄).
// 상주 모드가 경로 profEvery 개 중 하나만 On 을 켜고 Check 를 부름 = 재는 부담 (time.Now) 은 표본에만
type judgeProf struct {
	On bool         // 이번 Check 를 잼 (Check 가 끔)
	N  int64        // 잰 경로 수
	NS [profN]int64 // 단계별 걸린 시간 합 (나노초)
}

const profEvery = 64

// lap : 표본이면 t 부터 지금까지를 단계 i 에 더하고 지금을 돌려줌 (표본 아니면 아무것도 안 함)
func (p *judgeProf) lap(i int, t time.Time) time.Time {
	if !p.On {
		return t
	}
	now := time.Now()
	p.NS[i] += int64(now.Sub(t))
	return now
}

// Level : "high" (하이제킹 규칙) / "mid" / "low" / "" (의심 아님)
func (v *Verdict) Level() string { return levelFor(v.Score, v.Hijack) }

// levelFor : 하이제킹 규칙 + 점수 -> 등급 (watchdb.go rewhite 가 점수를 고친 뒤에도 씀). 규칙 밖은 점수가 높아도 mid
func levelFor(score int, hijack bool) string {
	switch {
	case hijack:
		return "high"
	case score >= levelMid:
		return "mid"
	case score >= levelLow:
		return "low"
	}
	return ""
}

// levelRank : 등급 -> 순위 (rankHigh ..). 문턱 (event_level) 비교
func levelRank(lv string) int {
	switch lv {
	case "high":
		return rankHigh
	case "mid":
		return rankMid
	case "low":
		return rankLow
	}
	return rankNone
}

// hijackRule : 하이제킹 = BGP New Origin + RPKI (Invalid Origin / Invalid Length / Notfound) + IRR (Mismatch / None, IRR 표 없음도 None).
// 단 RPKI Invalid Length 이고 IPv4 /24, IPv6 /48 보다 상세하면 아님, 덮는 이력의 다른 origin 이 AS_PATH 에 있으면 아님 (11-27 사용자).
// REG (감시 대역) 는 보지 않음
func hijackRule(v *Verdict, p netip.Prefix) bool {
	if !v.NewOrigin || v.OwnerPath || v.ROV == RovValid || v.IRR == "match" {
		return false
	}
	if v.ROV == RovInvalidLen {
		maxLen := hijackMaxLen4
		if p.Addr().Is6() {
			maxLen = hijackMaxLen6
		}
		if p.Bits() > maxLen {
			return false
		}
	}
	return true
}

// add : 근거 하나. 점수는 늘 더하고, 글은 detail 일 때만 남김 (부르는 쪽도 detail 일 때만 글을 만듦)
func (v *Verdict) add(code string, score int, text string) {
	v.Score += score
	if v.detail {
		v.Reasons = append(v.Reasons, Reason{code, score, text})
	}
}

// Check : add 경로 하나를 판정.
// 먼저 점수만 계산 (할당 / 글 만들기 없음), 건으로 열릴 것 (감시 대역 / event_level 이상) 이면 근거 글까지 한 번 더
// 11-28 : 블랙홀 community 가 없어도 다른 peer 가 같은 (prefix, origin) 을 블랙홀로 가졌으면 블랙홀 (blackhole.go).
// 하나 조회 (/api/check = check 를 바로 부름) 는 이 표를 보지 않음 = 점수 / 근거가 보임
func (j *Judge) Check(r *Route) Verdict {
	if r.Add && j.bh.Has(r.Prefix, r.Origin) {
		return Verdict{Kind: JudgeClose}
	}
	v := j.check(r, false)
	if j.prof.On { // 근거 글 만들기 (두 번째) 는 재지 않음
		j.prof.On = false
		if v.Kind == JudgeDone {
			j.prof.N++
		}
	}
	if v.Kind == JudgeDone && (v.Watch != nil || levelRank(v.Level()) >= j.cfg.EventLevel) { // 건으로 열릴 것만 (11-27 : low = 0 점부터라 0 점 경로가 많음)
		v = j.check(r, true)
	}
	return v
}

// check : 판정 한 번 (detail = 근거 글도)
func (j *Judge) check(r *Route, detail bool) Verdict {
	if !r.Add {
		return Verdict{Kind: JudgeSkip}
	}
	if j.isBlackhole(r.Comms) {
		return Verdict{Kind: JudgeClose}
	}
	if j.skipInternal(r) {
		return Verdict{Kind: JudgeSkip}
	}
	v := Verdict{Kind: JudgeDone, detail: detail}
	var t time.Time
	if j.prof.On {
		t = time.Now()
	}
	j.checkWatch(r, &v)
	t = j.prof.lap(profREG, t)
	j.checkRPKI(r, &v)
	j.checkASPA(r, &v) // 판정 시간은 RPKI 에 함께 셈
	t = j.prof.lap(profRPKI, t)
	j.checkIRR(r, &v)
	t = j.prof.lap(profIRR, t)
	j.checkHist(r, &v)
	j.prof.lap(profBGP, t)
	v.Hijack = hijackRule(&v, r.Prefix)
	if detail { // 근거는 중요도 순 (REG, BGP, ROV, ASPA, IRR = docs/score.md, 12-03 사용자). 판정은 RPKI 를 먼저 (BGP New Origin 이 RPKI valid 를 봄)
		slices.SortStableFunc(v.Reasons, func(a, b Reason) int { return codeRank(a.Code) - codeRank(b.Code) })
	}
	return v
}

// codeRank : 근거 code -> 중요도 순서 (REG 0, BGP 1, ROV 2, ASPA 3, IRR 4)
func codeRank(code string) int {
	switch {
	case code == "watch", code == "white", code == "watch-owner":
		return 0
	case strings.HasPrefix(code, "bgp-"), code == "new-origin":
		return 1
	case strings.HasPrefix(code, "rpki-"):
		return 2
	case strings.HasPrefix(code, "aspa-"):
		return 3
	}
	return 4
}

// isBlackhole : community 목록 (공백 구분) 에 블랙홀 community 가 있는지 (나누기 할당 없이).
// 설정 그대로 (65535:666) 또는 *:N 꼴이면 뒤 값 (콜론 뒤) 만 봄 (11-28 사용자 : *:666)
func (j *Judge) isBlackhole(comms string) bool {
	for comms != "" {
		c, rest, _ := strings.Cut(comms, " ")
		if c != "" && j.cfg.Blackhole[c] {
			return true
		}
		if len(j.cfg.BlackholeAny) > 0 {
			if _, v, ok := strings.Cut(c, ":"); ok && j.cfg.BlackholeAny[v] {
				return true
			}
		}
		comms = rest
	}
	return false
}

// skipInternal : 내부 경로 (peer AS = 우리 AS) 는 지정 라우터의 것만, 경로 길이 0 / 사설 AS origin 은 안 봄 (기존 hijack.mon 규칙)
func (j *Judge) skipInternal(r *Route) bool {
	if j.cfg.LocalAS == 0 || r.PeerAS != j.cfg.LocalAS {
		return false
	}
	return !j.cfg.IBGPRouters[r.Router] || r.PathLen == 0 || isPrivateAS(r.Origin)
}

// isPrivateAS : 기존 hijack.mon 과 같은 범위 (64496 ~ 65535 : 문서용 + 사설 16 비트 + 예약)
func isPrivateAS(as uint32) bool { return as >= 64496 && as <= 65535 }

// checkWatch : 집중 감시 대역 안인데 origin 도 AS_PATH 도 등록 AS (같은 prefix 의 줄 모두) 가 아니면
func (j *Judge) checkWatch(r *Route, v *Verdict) {
	if j.watch == nil {
		return
	}
	e, found, allowed := j.watch.Match(r.Prefix, r.Origin, r.Path)
	if !found {
		return
	}
	if allowed {
		if e.AS != r.Origin {
			v.ViaOwner = e.AS
		}
		return
	}
	if j.own.HasOther(r.Router, r.PeerIP, r.Prefix, r.Origin) { // 다른 peer 가 같은 (prefix, origin) 을 주인을 거쳐 받음 = 하이제킹 아님 (11-28 사용자)
		v.OwnerPath = true
		text := ""
		if v.detail {
			text = fmt.Sprintf("%s%v (AS%d, %s): another peer has the same origin via AS%d (not a hijack)", watchOwnerPrefix, e.Prefix, e.AS, e.Descr, e.AS)
		}
		v.add("watch-owner", 0, text)
		return
	}
	v.Watch = &e
	text := ""
	if v.detail {
		text = watchText(e, r.Origin)
	}
	v.add("watch", scoreWatch, text)
	if w, ok := j.watch.WhiteMatch(r.Prefix, r.Origin, r.Path); ok {
		v.White = &w
		if v.detail {
			text = whiteText(w)
		}
		v.add("white", scoreWhite, text)
	}
}

// watchText : 감시 대역 오류 근거 글 (watchdb.go rewatch 도 씀). 11-26 전 글 = "집중 감시 대역 ..." (DB, 열린 건)
func watchText(e WatchEntry, origin uint32) string {
	return fmt.Sprintf("%s%v (AS%d, %s) but origin AS%d", watchPrefix, e.Prefix, e.AS, e.Descr, origin)
}

const watchPrefix = "Watch-range violation "

const watchOwnerPrefix = "Watch-range owner path " // 다른 peer 에 주인을 거친 경로가 있어 감시 규칙을 건너뜀 (11-28)

// checkRPKI : RFC 6811 상태에 따라 점수
func (j *Judge) checkRPKI(r *Route, v *Verdict) {
	if j.rpki == nil {
		return
	}
	state, hits := j.rpki.Validate(r.Prefix, r.Origin, r.OriginOK, v.detail)
	v.ROV = state
	switch state {
	case RovInvalidAS:
		v.add("rpki-invalid-as", scoreInvalidAS, "ROV invalid (origin mismatch): VRP "+hitList(hits))
	case RovInvalidLen:
		v.add("rpki-invalid-length", scoreInvalidLen, "ROV invalid (maxLength exceeded): VRP "+hitList(hits))
	case RovValid:
		v.add("rpki-valid", scoreValid, "ROV valid")
	case RovNotFound:
		v.add("rpki-notfound", 0, "ROV not-found: no covering VRP") // 알림용 (점수 0)
	}
}

// setProviders : ASPA downstream 로 볼 AS = 설정 [aspa] providers 의 번호, 설정이 없으면 우리 AS 가 해태 ASPA 에 등록한 제공자.
// 해태 ASPA 를 처음 읽거나 바꾼 뒤마다 부름 (판정과 같은 잠금 안). 집합이 바뀌었으면 true
func (j *Judge) setProviders() bool {
	ps := make(map[uint32]bool, len(j.cfg.ASPAProviders)+4)
	for a := range j.cfg.ASPAProviders {
		ps[a] = true
	}
	if j.cfg.ASPAFromASPA && j.rpki != nil {
		for _, a := range j.rpki.aspa[j.cfg.LocalAS] {
			if a != 0 { // AS0 = 제공자 없음
				ps[a] = true
			}
		}
	}
	changed := !maps.Equal(ps, j.provs)
	j.provs = ps
	return changed
}

// provList : 로그용 (작은 수부터)
func (j *Judge) provList() string {
	as := slices.Sorted(maps.Keys(j.provs))
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = strconv.FormatUint(uint64(a), 10)
	}
	return strings.Join(s, ", ")
}

// checkASPA : AS_PATH 의 ASPA 경로 검증 (aspa.go). 점수 0 = 보이기만 (12-03, 가중치는 사용자가 정함)
func (j *Judge) checkASPA(r *Route, v *Verdict) {
	if j.rpki == nil {
		return
	}
	res := j.rpki.ValidatePath(r.Path, j.provs)
	v.ASPA = res.State
	if res.State == AspaNone {
		return
	}
	text := ""
	if v.detail {
		text = j.rpki.aspaText(r.Path, res)
	}
	v.add("aspa-"+aspaName[res.State], scoreASPA[res.State], text)
}

// checkIRR : 경로를 덮는 (같거나 짧은) route 객체 모두와 비교 (11-27 사용자 : 하나라도 이 origin 이면 Match).
// origin 이 있으면 감점, 다른 origin 만 있으면 가점. 11-27 사용자 : RPKI 값과 상관없이 셈 (전에는 RPKI not-found 일 때만)
func (j *Judge) checkIRR(r *Route, v *Verdict) {
	if j.irr == nil {
		return
	}
	res, ok := j.irr.Lookup(r.Prefix, r.Origin)
	if !ok {
		v.IRR = "none"
		v.add("irr-none", 0, "IRR: no covering route object") // 점수 0
		return
	}
	if res.Match > 0 {
		v.IRR = "match"
		v.add("irr-match", scoreIRRMatch, j.irrText(v, res, r.Origin, "has this origin: ", true))
		return
	}
	v.IRR = "conflict"
	text := ""
	if v.detail {
		text = "IRR: covering route objects have other origins only: " + j.irr.DescribeOthers(r.Prefix, r.Origin) // 11-27 사용자 : (prefix, AS) 모두
	}
	v.add("irr-conflict", scoreIRRConflict, text)
}

// checkHist : 과거 BGP 이력 (11-27 사용자 : 넷으로 나눔).
// 이력은 경로를 덮는 (같거나 짧은) prefix 모두에서 찾음 (11-27 사용자 : 가장 긴 것 / 같은 것만이 아니라 덮으면 됨).
//   - BGP Known : 덮는 prefix 에 이 origin 이 known 넘게 테이블에 있었고 forget 안 (감점, 감시 대역 / 메일 규칙은 그대로)
//   - New Origin : 이력이 known 만큼 쌓였고 RPKI valid 가 아닐 때, 지난 hist_days 동안 (쌓인 만큼) 덮는 prefix 에 다른 origin 이 있었음 (가점).
//     이 origin 을 처음 보든, known 보다 짧게 본 적이 있든 같음 (경로를 판정한 뒤 이력에 넣으므로 두 번째 peer / 다시 판정 때 자기 자신이 "본 적 있음" 이 됨, 11-26)
//   - BGP Unknown : 그 밖 (known 보다 짧게 본 경로 / 처음 보는 prefix / RPKI valid 인 새 origin). 이력이 known 만큼 쌓인 뒤 (전에는 모든 경로가 Unknown 이 됨).
//     11-27 전에는 bgp-seen / bgp-new-prefix (0 점) 로 나눴으나 위와 같은 까닭으로 첫 판정 = New prefix, 0.1 초 뒤 = Seen 이 되어 합침
func (j *Judge) checkHist(r *Route, v *Verdict) {
	if j.hist == nil {
		return
	}
	now := hourOf(time.Now())
	days := uint32(j.cfg.HistDays)
	c := j.hist.Cover(r.Prefix, r.Origin, now-days*24, now) // 덮는 prefix 모두 (11-27). 이력이 hist_days 보다 짧으면 쌓인 것 모두
	mine, seen, others := c.Mine, c.Seen, c.Others
	if seen && j.known(mine, now) {
		j.addKnown(r, v, mine, c.MinePfx)
		return
	}
	full := days > 0 && now >= j.hist.Since+uint32(max(j.cfg.KnownHours, 1)) // 이력이 known 만큼 쌓임 = 짧은 / 오래 있던 경로를 가를 수 있음
	if !full {
		return
	}
	since := now - min(days*24, now-j.hist.Since) // 다른 origin 을 찾은 때부터 (쌓인 만큼, 최대 hist_days)
	span := max((now-since+12)/24, 1)             // 근거 글의 "지난 N 일"
	text := ""
	if others > 0 && v.ROV != RovValid && j.ownerGone(r, v, since) { // 이전 origin 이 모두 사라짐 + RPKI Notfound + IRR None = 주인 바뀜 (11-28 사용자)
		if v.detail {
			text = fmt.Sprintf("BGP history: other origins in the last %d days: %s. All gone now = changed to AS%d (ROV Notfound, IRR None, so not a new origin)",
				span, j.otherList(r, since), r.Origin)
		}
		v.add("bgp-unknown", scoreUnknown, text)
		return
	}
	if others > 0 && v.ROV != RovValid {
		switch {
		case !v.detail:
		case seen:
			text = fmt.Sprintf("BGP history: other origins in the last %d days: %s. AS%d is a new origin (%[5]d h since %[4]s, under known %[6]d h)",
				span, j.otherList(r, since), r.Origin, secStr(mine.firstAt()), mine.Hours, j.cfg.KnownHours)
		default:
			text = fmt.Sprintf("BGP history: other origins in the last %d days: %s. AS%d is new", span, j.otherList(r, since), r.Origin)
		}
		v.NewOrigin = true
		v.add("new-origin", scoreNewOrigin, text)
		if as, ok := j.ownerInPath(r, since); ok { // 원래 주인 AS 를 거쳐 온 경로 (고객 AS 에 나눠 준 것 등) = 점수는 그대로, 하이제킹에서만 뺌
			v.OwnerPath = true
			if v.detail {
				text = fmt.Sprintf("AS Path has the covering-history origin AS%d (not a hijack)", as)
			}
			v.add("bgp-path-owner", 0, text)
		}
		return
	}
	switch {
	case !v.detail:
	case others > 0: // RPKI valid 인 새 origin : ROA 가 허락했으므로 새 origin 가점 없이 Unknown
		text = fmt.Sprintf("BGP history: other origins in the last %d days: %s. AS%d under known (ROV valid, so not a new origin)",
			span, j.otherList(r, since), r.Origin)
	case seen:
		text = fmt.Sprintf("BGP history: AS%d route%s only %[4]d h since %[3]s (last %[5]s, under known %[6]d h)",
			r.Origin, coverWhere(c.MinePfx, r.Prefix), secStr(mine.firstAt()), mine.Hours, hourStr(mine.Last), j.cfg.KnownHours)
	default:
		text = fmt.Sprintf("BGP history: this prefix (incl. covering) was not in the table for %d days (new prefix)", span)
	}
	v.add("bgp-unknown", scoreUnknown, text)
}

// ownerGone : 이전 origin 사라짐 예외 (11-28 사용자, 예 : 옛 origin AS64510 이 사라진 뒤 AS64511 이 광고) = RPKI Notfound, IRR None (표 없음 포함) 이고
// 덮는 이력의 다른 origin (since 시 이후, otherList 와 같은 목록) 을 지금 가진 peer 가 하나도 없음. 상주 모드 + Held 가 맞을 때만 (스냅숏 끝 뒤)
func (j *Judge) ownerGone(r *Route, v *Verdict, since uint32) bool {
	if !j.live || !j.held || v.ROV != RovNotFound || (v.IRR != "none" && v.IRR != "") {
		return false
	}
	return AllGone(j.hist.CoverOthers(r.Prefix, r.Origin, since))
}

// addKnown : 오래 있던 경로 = BGP Known (11-27 : L / S 나눔 없앰)
func (j *Judge) addKnown(r *Route, v *Verdict, mine histOrigin, at netip.Prefix) {
	text := ""
	if v.detail {
		text = fmt.Sprintf("BGP history: AS%d route%s in the table for %[4]d h since %[3]s (known %[5]d h or more, last %[6]s)",
			r.Origin, coverWhere(at, r.Prefix), secStr(mine.firstAt()), mine.Hours, j.cfg.KnownHours, hourStr(mine.Last))
	}
	v.Known = true
	v.add("bgp-known", scoreKnown, text)
}

// ownerInPath : 경로를 덮는 이력의 다른 origin (since 시 이후, otherList 와 같은 목록) 중 AS_PATH 에 있는 첫 AS (11-27 사용자).
// New Origin 일 때만 부름 (CoverOthers 가 할당)
func (j *Judge) ownerInPath(r *Route, since uint32) (uint32, bool) {
	for _, x := range j.hist.CoverOthers(r.Prefix, r.Origin, since) {
		if PathHas(r.Path, x.Origin) {
			return x.Origin, true
		}
	}
	return 0, false
}

// otherList : 지난 since 시 이후 경로를 덮는 prefix 의 다른 origin 모두 = "10.0.0.0/8 AS174, 10.0.0.0/24 AS3356" (근거 글, 11-27 사용자 : 모두).
// 상주 모드는 판정 때 그 경로가 지금 있는지도 붙임 (11-28 사용자) : "(지금 있음, peer 12)" / "(사라짐 : 2026-11-28 15:00 ~ 16:00 사이)".
// 사라진 때는 이력이 시 단위 (마지막으로 있던 시) 라 한 시간 폭. 괄호 안에 "AS" 로 시작하는 낱말을 넣지 않음 (web.go victimAS 가 낱말로 읽음)
func (j *Judge) otherList(r *Route, since uint32) string {
	var b strings.Builder
	for i, x := range j.hist.CoverOthers(r.Prefix, r.Origin, since) {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%v AS%d", x.Prefix, x.Origin)
		switch {
		case !j.live:
		case x.Held > 0:
			fmt.Fprintf(&b, " (present now, %d peers)", x.Held)
		default:
			fmt.Fprintf(&b, " (gone between %s ~ %s)", hourStr(x.Last), time.Unix(int64(x.Last+1)*3600, 0).Format("15:04"))
		}
	}
	return b.String()
}

// coverWhere : 이력이 경로와 다른 (덮는) prefix 의 것이면 " (덮는 q)" (근거 글)
func coverWhere(at, p netip.Prefix) string {
	if at == p {
		return ""
	}
	return " (covering " + at.String() + ")"
}

// known : 오래 있던 경로인지 (있던 시간 >= known, 마지막으로 있던 시가 forget 안)
func (j *Judge) known(o histOrigin, now uint32) bool {
	return j.cfg.KnownHours > 0 && int(o.Hours) >= j.cfg.KnownHours && o.Last+j.hist.Forget >= now
}

// irrText : IRR 근거 글 (detail 일 때만)
func (j *Judge) irrText(v *Verdict, res IRRResult, origin uint32, what string, same bool) string {
	if !v.detail {
		return ""
	}
	where := "the same prefix"
	if !res.Exact {
		where = "covering " + res.Prefix.String()
	}
	return "IRR: " + where + " " + what + j.irr.Describe(res.Prefix, origin, same)
}

// hitList : VRP 근거 글자 (많으면 앞 5 개 + 개수)
func hitList(hits []VRPHit) string {
	var b strings.Builder
	for i, h := range hits {
		if i == 5 {
			fmt.Fprintf(&b, " and %d more", len(hits)-5)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(h.String())
	}
	return b.String()
}

// prefixKey : 묶음 열쇠 (prefix + origin)
type prefixKey struct {
	Prefix netip.Prefix
	Origin uint32
}
