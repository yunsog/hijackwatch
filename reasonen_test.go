// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// 근거 글 영어 : judge.go 의 글 모양마다 한글이 남지 않음 (judge.go 의 글을 바꾸면 여기 표본도), 한국어 화면은 그대로
func TestReasonText(t *testing.T) {
	p := netip.MustParsePrefix("203.0.113.0/24")
	cover := netip.MustParsePrefix("203.0.112.0/23")
	w := WatchEntry{Prefix: p, AS: 64501, Descr: "우리"}
	others := "203.0.112.0/23 AS64501 (지금 있음, peer 3), 203.0.113.0/24 AS64502 (사라짐 : 2026-11-30 09:00 ~ 10:00 사이)"
	samples := []string{
		fmt.Sprintf("%s%v (AS%d, %s) : 다른 peer 에 AS%d 를 거친 같은 origin 경로 있음 (하이제킹 아님)", "감시 대역 주인 경유 ", p, 64501, "우리", 64501), // 12-01 까지의 한국어 글
		fmt.Sprintf("%s%v (AS%d, %s): another peer has the same origin via AS%d (not a hijack)", watchOwnerPrefix, p, 64501, "우리", 64501),
		watchText(w, 64509),
		"집중 감시 대역 203.0.113.0/24 (AS64501, 우리) 인데 origin AS64509", // 11-26 전 글
		whiteText(w),
		"예외 203.0.113.0/24 AS64501 (우리) : 메일 안 함",
		"RPKI invalid (origin 다름) : VRP 203.0.113.0/24-24 AS64501, a, b, c, d 외 2 개",
		"RPKI invalid (maxLength 초과) : VRP 203.0.112.0/23-23 AS64501",
		"RPKI not-found : 덮는 VRP 없음",
		"IRR 덮는 route 객체 없음",
		"IRR 같은 prefix 에 이 origin 있음 : AS64501 (RADB)",
		"IRR 덮는 203.0.112.0/23 에 이 origin 있음 : AS64501 (RADB) 외 3 개",
		"IRR 덮는 route 객체는 다른 origin 만 : 203.0.112.0/23 AS64502 (RIPE)",
		"IRR 같은 prefix 에는 다른 origin 만 : AS64502 (RIPE)",
		fmt.Sprintf("과거 BGP : 지난 %d 일 다른 origin : %s. 모두 지금 없음 = AS%d 로 바뀜 (RPKI Notfound, IRR None 이라 새 origin 아님)", 30, others, 64509),
		fmt.Sprintf("과거 BGP : 지난 %d 일 다른 origin : %s. AS%d 는 새 origin (%s 부터 %d 시간, known %d 시간 미만)", 30, others, 64509, "12-01 09:00", 3, 24),
		fmt.Sprintf("과거 BGP : 지난 %d 일 다른 origin : %s. AS%d 는 처음", 4, others, 64509),
		fmt.Sprintf("AS Path 에 덮는 이력 origin AS%d 있음 (하이제킹 아님)", 64501),
		fmt.Sprintf("과거 BGP : 지난 %d 일 다른 origin : %s. AS%d 는 known 미만 (RPKI valid 라 새 origin 아님)", 30, others, 64509),
		fmt.Sprintf("과거 BGP : AS%d 경로%s가 %s 부터 %d 시간만 있었음 (마지막 %s, known %d 시간 미만)", 64509, coverWhere(cover, p), "12-01 09:00", 3, "2026-12-01 11:00", 24),
		fmt.Sprintf("과거 BGP : 지난 %d 일 이 prefix (덮는 것 포함) 가 BGP 테이블에 없었음 (처음 보는 prefix)", 30),
		fmt.Sprintf("과거 BGP : AS%d 경로%s가 %s 부터 %d 시간 BGP 테이블에 있었음 (known %d 시간 이상, 마지막 %s)", 64501, coverWhere(p, p), "11-01 00:00", 720, 24, "2026-12-01 11:00"),
		"과거 BGP : AS64501 경로가 11-01 00:00 부터 720 시간 BGP 테이블에 있었음 (마지막 12-01 11시)", // 11-27 전 글 (시각 = "11시")
		"과거 BGP : 지난 30 일 이 prefix 의 origin 은 AS64501 등 2 개, AS64509 는 처음",
	}
	hangul := regexp.MustCompile(`[가-힣]+`)
	for _, s := range samples {
		if got := reasonText(s, "ko"); got != s {
			t.Errorf("한국어가 바뀜 : %q", got)
		}
		got := reasonText(s, "en")
		// 데이터 (감시 대역 설명 "우리") 는 그대로 = 그 글자만 빼고 봄
		if rest := hangul.ReplaceAllStringFunc(got, func(m string) string {
			if m == "우리" {
				return ""
			}
			return m
		}); hangul.MatchString(rest) {
			t.Errorf("한글이 남음 : %q -> %q", s, got)
		}
	}
	if got := reasonText("모르는 글", "en"); got != "모르는 글" {
		t.Errorf("모르는 글 : %q", got)
	}
}

// 12-03 : DB 의 옛 글을 ROV 로 바꾼 것 (한국어 글 포함) 도 영어 / 짧은 표시가 맞음, 열린 건 파일의 RPKI 글은 읽을 때 ROV
func TestReasonROV(t *testing.T) {
	for in, want := range map[string]string{
		"ROV invalid (origin 다름) : VRP 198.18.0.0/15-15 AS64501": "ROV invalid (origin mismatch): VRP 198.18.0.0/15-15 AS64501",
		"ROV not-found : 덮는 VRP 없음":                              "ROV not-found: no covering VRP",
		"RPKI not-found : 덮는 VRP 없음":                             "ROV not-found: no covering VRP",
	} {
		if got := reasonText(in, "en"); got != want {
			t.Errorf("%q -> %q", in, got)
		}
	}
	for in, want := range map[string]string{"ROV not-found : 덮는 VRP 없음": "ROV Notfound", "ROV invalid (maxLength exceeded): VRP x": "ROV Invalid Length", "RPKI valid": "ROV Valid"} {
		if got := reasonTag(in).Label; got != want {
			t.Errorf("%q : %s", in, got)
		}
	}
	if got := rovText.Replace("BGP history: x. All gone now = changed to AS1 (RPKI Notfound, IRR None, so not a new origin)"); !strings.Contains(got, "(ROV Notfound,") {
		t.Error(got)
	}
}
