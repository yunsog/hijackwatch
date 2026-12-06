// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestTLBuckets : 칸 셈 (경계, 1 분 안 건, 열린 건, 같은 묶음 여러 줄 = 1 건, 범위 밖)
func TestTLBuckets(t *testing.T) {
	start := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	at := func(m, s int) time.Time {
		return start.Add(time.Duration(m)*time.Minute + time.Duration(s)*time.Second)
	}
	now := at(9, 30) // 칸 10 개 중 9 번 칸 안
	evs := []tlEv{
		{"1", "10.0.0.0/24", 65001, at(1, 0), at(3, 0)},       // 1, 2 칸 (3:00 에 닫힘 = 3 칸 아님)
		{"1", "10.0.0.0/24", 65001, at(2, 10), at(4, 5)},      // 같은 묶음 다른 peer : 2 칸은 한 번만, 3, 4 칸 더함
		{"1", "10.0.1.0/24", 65001, at(5, 10), at(5, 40)},     // 1 분 안 = 5 칸
		{"1", "10.0.2.0/24", 65002, at(6, 0), at(6, 0)},       // 길이 0 = 6 칸
		{"world", "1.1.1.0/24", 13335, at(8, 0), time.Time{}}, // 열린 건 = 8 ~ 9 칸 (지금까지)
		{"world", "2.2.2.0/24", 3333, at(-5, 0), at(0, 30)},   // 앞에서 시작 = 0 칸
		{"world", "3.3.3.0/24", 3333, at(-5, 0), at(0, 0)},    // start 에 닫힘 = 없음
		{"world", "4.4.4.0/24", 3333, at(10, 0), at(12, 0)},   // 범위 뒤 = 없음
	}
	got := tlBuckets(evs, start, time.Minute, 10, now)
	want := map[string][]int{
		"1":     {0, 1, 1, 1, 1, 1, 1, 0, 0, 0},
		"world": {1, 0, 0, 0, 0, 0, 0, 0, 1, 1},
	}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s = %v, 바람 %v", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("줄 = %v", got)
	}
}

// TestTLBucketsOverlap : 같은 칸에 여러 묶음 = 묶음 수, 한 묶음이 닫혔다 다시 열려도 한 칸 1 번
func TestTLBucketsOverlap(t *testing.T) {
	start := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	evs := []tlEv{
		{"2", "a", 1, at(0), at(10)},
		{"2", "a", 1, at(20), at(30)}, // 다시 열림 (같은 칸)
		{"2", "b", 1, at(5), at(70)},
		{"2", "c", 2, at(50), at(130)},
	}
	got := tlBuckets(evs, start, time.Minute, 3, at(200))
	if w := []int{3, 2, 1}; !slices.Equal(got["2"], w) {
		t.Errorf("= %v, 바람 %v", got["2"], w)
	}
}

// TestTLNice : 왼쪽 숫자 눈금 (0 부터, 4 칸 안, 1 / 2 / 5 간격)
func TestTLNice(t *testing.T) {
	for _, c := range []struct {
		mx, top int
		ticks   []int
	}{
		{0, 1, []int{0, 1}},
		{1, 1, []int{0, 1}},
		{3, 3, []int{0, 1, 2, 3}},
		{5, 6, []int{0, 2, 4, 6}},
		{67, 80, []int{0, 20, 40, 60, 80}},
		{1234, 1500, []int{0, 500, 1000, 1500}},
	} {
		top, ticks := tlNice(c.mx)
		if top != c.top || !slices.Equal(ticks, c.ticks) {
			t.Errorf("%d = %d %v, 바람 %d %v", c.mx, top, ticks, c.top, c.ticks)
		}
	}
}

// TestTLLines : 계단 선 = 값이 바뀌는 칸에서만 꺾음, 선마다 색 class, 고른 칸 세로 선
func TestTLLines(t *testing.T) {
	svg := string(tlLines([][]int{{0, 0, 2, 2, 0}, {1, 1, 1, 1, 1}}, []int{1, 2}, 2, []int{0, 1, 2}, 3))
	for _, w := range []string{`class="tl-line k1" d="M0 97.0 H400.0 V3.0 H800.0 V97.0 H1000"`, `class="tl-line k2" d="M0 50.0 H1000"`, `class="tl-on" x1="700.0"`} {
		if !strings.Contains(svg, w) {
			t.Errorf("%q 없음 : %s", w, svg)
		}
	}
	if n := strings.Count(svg, `class="tl-grid"`); n != 3 {
		t.Errorf("가로 선 %d", n)
	}
}
