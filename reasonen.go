// SPDX-License-Identifier: Apache-2.0

package main

// reasonen.go : 옛 한국어 의심 근거 글의 영어 (12-02).
//
// 근거 글은 판정 (judge.go) 때 글로 만들어 건 / DB / 메일에 그대로 남음 (키가 아니라 글). 12-02 부터 새 글은 영어로 만듦 (아래 영어 글이 그 틀).
// 그 전의 한국어 글 (DB / 열린 건에 남은 것) 은 글 모양 (정규식) 으로 영어로 바꿔 보임 = 틀의 rtext, 짧은 표시 (web.go reasonTag) 도 먼저 영어로 바꾼 뒤 가름.
// 모양이 맞지 않는 글은 그대로. judge.go 의 글을 바꾸면 여기 영어 틀도 (시험 = reasonen_test.go)

import "regexp"

// reasonRule : 통째로 맞는 글 모양 -> 영어 ($1 .. = 잡은 값)
type reasonRule struct {
	re *regexp.Regexp
	to string
}

func rule(re, to string) reasonRule { return reasonRule{regexp.MustCompile(`^(?:` + re + `)$`), to} }

// reasonWhole : 근거 글 하나 (judge.go 의 글 + 옛 판의 DB 글)
var reasonWhole = []reasonRule{
	rule(`감시 대역 주인 경유 (\S+) \((AS\d+), (.*)\) : 다른 peer 에 (AS\d+) 를 거친 같은 origin 경로 있음 \(하이제킹 아님\)`,
		"Watch-range owner path ${1} (${2}, ${3}): another peer has the same origin via ${4} (not a hijack)"),
	rule(`(?:감시 대역 오류|집중 감시 대역) (\S+) \((AS\d+), (.*)\) 인데 origin (AS\d+)`, "Watch-range violation ${1} (${2}, ${3}) but origin ${4}"), // 집중 = 11-26 전 글
	rule(`(?:White List|예외) (\S+) (AS\d+) \((.*)\) : 메일 안 함`, "White List ${1} ${2} (${3}): no mail"),                                  // 예외 = 11-26 전 글
	rule(`(?:RPKI|ROV) invalid \(origin 다름\) : VRP (.*)`, "ROV invalid (origin mismatch): VRP ${1}"),
	rule(`(?:RPKI|ROV) invalid \(maxLength 초과\) : VRP (.*)`, "ROV invalid (maxLength exceeded): VRP ${1}"),
	rule(`(?:RPKI|ROV) not-found : 덮는 VRP 없음`, "ROV not-found: no covering VRP"),
	rule(`IRR 덮는 route 객체 없음`, "IRR: no covering route object"),
	rule(`IRR 같은 prefix 에 이 origin 있음 : (.*)`, "IRR: the same prefix has this origin: ${1}"),
	rule(`IRR 덮는 (\S+) 에 이 origin 있음 : (.*)`, "IRR: covering ${1} has this origin: ${2}"),
	rule(`IRR 덮는 route 객체는 다른 origin 만 : (.*)`, "IRR: covering route objects have other origins only: ${1}"),
	rule(`IRR 같은 prefix 에는 다른 origin 만 : (.*)`, "IRR: the same prefix has other origins only: ${1}"), // 11-27 전 글
	rule(`IRR 덮는 (\S+) 에는 다른 origin 만 : (.*)`, "IRR: covering ${1} has other origins only: ${2}"),
	rule(`과거 BGP : 지난 (\d+) 일 다른 origin : (.*)\. 모두 지금 없음 = (AS\d+) 로 바뀜 \((?:RPKI|ROV) Notfound, IRR None 이라 새 origin 아님\)`,
		"BGP history: other origins in the last ${1} days: ${2}. All gone now = changed to ${3} (ROV Notfound, IRR None, so not a new origin)"),
	rule(`과거 BGP : 지난 (\d+) 일 다른 origin : (.*)\. (AS\d+) 는 새 origin \((.+) 부터 (\d+) 시간, known (\d+) 시간 미만\)`,
		"BGP history: other origins in the last ${1} days: ${2}. ${3} is a new origin (${5} h since ${4}, under known ${6} h)"),
	rule(`과거 BGP : 지난 (\d+) 일 다른 origin : (.*)\. (AS\d+) 는 처음`, "BGP history: other origins in the last ${1} days: ${2}. ${3} is new"),
	rule(`과거 BGP : 지난 (\d+) 일 다른 origin : (.*)\. (AS\d+) 는 known 미만 \((?:RPKI|ROV) valid 라 새 origin 아님\)`,
		"BGP history: other origins in the last ${1} days: ${2}. ${3} under known (ROV valid, so not a new origin)"),
	rule(`AS Path 에 덮는 이력 origin (AS\d+) 있음 \(하이제킹 아님\)`, "AS Path has the covering-history origin ${1} (not a hijack)"),
	rule(`과거 BGP : (AS\d+) 경로(.*?)가 (.+) 부터 (\d+) 시간만 있었음 \(마지막 (.+), known (\d+) 시간 미만\)`,
		"BGP history: ${1} route${2} only ${4} h since ${3} (last ${5}, under known ${6} h)"),
	rule(`과거 BGP : (AS\d+) 경로(.*?)가 (.+) 부터 (\d+) 시간 BGP 테이블에 있었음 \(known (\d+) 시간 이상, 마지막 (.+)\)`,
		"BGP history: ${1} route${2} in the table for ${4} h since ${3} (known ${5} h or more, last ${6})"),
	rule(`과거 BGP : 지난 (\d+) 일 이 prefix \(덮는 것 포함\) 가 BGP 테이블에 없었음 \(처음 보는 prefix\)`,
		"BGP history: this prefix (incl. covering) was not in the table for ${1} days (new prefix)"),
	// 11-27 전 글 (DB)
	rule(`과거 BGP : (AS\d+) 경로가 (.+) 부터 (\d+) 시간 BGP 테이블에 있었음 \(마지막 (.+)\)`, "BGP history: ${1} route in the table for ${3} h since ${2} (last ${4})"),
	rule(`과거 BGP : 지난 (\d+) 일 이 prefix 의 origin 은 (AS\d+) 등 (\d+) 개, (AS\d+) 는 처음`, "BGP history: last ${1} days origins were ${2} and others (${3}), ${4} is new"),
	rule(`과거 BGP : 지난 (\d+) 일 이 prefix 의 origin 은 (AS\d+) 등 (\d+) 개, (AS\d+) 는 새 origin \((.+) 부터 (\d+) 시간, known (\d+) 시간 미만\)`,
		"BGP history: last ${1} days origins were ${2} and others (${3}), ${4} is a new origin (${6} h since ${5}, under known ${7} h)"),
	rule(`과거 BGP : 지난 (\d+) 일 이 prefix 가 BGP 테이블에 없었음 \(처음 보는 prefix\)`, "BGP history: prefix not in the table for ${1} days (new prefix)"),
}

// reasonInline : 잡은 값 안의 조각 (VRP / IRR / 다른 origin 목록)
var reasonInline = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(` 외 (\d+) 개`), " and ${1} more"},
	{regexp.MustCompile(` \(덮는 ([^)]+)\)`), " (covering ${1})"},
	{regexp.MustCompile(` \(지금 있음, peer (\d+)\)`), " (present now, ${1} peers)"},
	{regexp.MustCompile(` \(사라짐 : ([^~)]+) ~ ([^)]+) 사이\)`), " (gone between ${1} ~ ${2})"},
	{regexp.MustCompile(`(\d{1,2})시`), "${1}:00"}, // 11-27 전 글의 "15시" (숫자 바로 뒤 = "720 시간" 은 아님)
}

// reasonText : 근거 글 -> 화면 글 (한국어 = 그대로, English = 모양이 맞으면 영어, 아니면 그대로)
func reasonText(s, lang string) string {
	if lang != "en" {
		return s
	}
	for _, r := range reasonWhole {
		if r.re.MatchString(s) {
			s = r.re.ReplaceAllString(s, r.to)
			break
		}
	}
	for _, r := range reasonInline {
		s = r.re.ReplaceAllString(s, r.to)
	}
	return s
}
