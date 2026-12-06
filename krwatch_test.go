// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRangeToCIDR4(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"198.18.4.0", "198.18.7.255", "198.18.4.0/22"},
		{"10.0.0.0", "10.0.2.255", "10.0.0.0/23 10.0.2.0/24"},
		{"10.0.0.1", "10.0.0.6", "10.0.0.1/32 10.0.0.2/31 10.0.0.4/31 10.0.0.6/32"},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0"},
	} {
		var got []string
		for _, p := range rangeToCIDR4(netip.MustParseAddr(c.a), netip.MustParseAddr(c.b)) {
			got = append(got, p.String())
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s - %s : %s", c.a, c.b, s)
		}
	}
}

func TestReadKRList(t *testing.T) {
	dir := t.TempDir()
	v4, v6 := filepath.Join(dir, "v4.tsv"), filepath.Join(dir, "v6.tsv")
	os.WriteFile(v4, []byte("기관명\t영문서비스명\t시작주소\t끝주소\t개수(/24)\t할당일\n가\tA\t10.0.0.0\t10.0.2.255\t3\t2000.08.30.\n"), 0o644)
	os.WriteFile(v6, []byte("기관명\t영문서비스명\t시작주소\t프리픽스\t개수\t할당일\n나\tB\t2001:0EF8::\t/32\t65,536\t2004.05.24.\n"), 0o644)
	a, err := readKRList(v4)
	if err != nil || len(a) != 2 || a[1].Prefix.String() != "10.0.2.0/24" || a[0].Org != "가" || a[0].Date != "2000.08.30." {
		t.Fatalf("v4 : %+v %v", a, err)
	}
	b, err := readKRList(v6)
	if err != nil || len(b) != 1 || b[0].Prefix.String() != "2001:ef8::/32" {
		t.Fatalf("v6 : %+v %v", b, err)
	}
}

// 기준선 / 할당 줄, 기존 reg 안은 건드리지 않음, MOAS, AS 0, -kr-move
func TestBuildKRWatch(t *testing.T) {
	pf := mustPrefix
	in := krInput{
		Allocs: []krAlloc{
			{pf("10.0.0.0/16"), "가", "2000.01.01."}, // 경로 둘 (origin 100 둘, 200 하나)
			{pf("10.1.0.0/16"), "가", "2000.01.02."}, // 경로 없음 -> 기관 가 의 가장 많은 origin 100
			{pf("10.2.0.0/16"), "나", "2000.01.03."}, // 경로 없는 기관 -> AS 0
			{pf("10.3.0.0/16"), "다", "2000.01.04."}, // 기존 reg (구분 4) 에 덮임 -> 안 건드림
			{pf("2001:db8::/32"), "라", "2004.01.01."},
		},
		Reg: []WatchEntry{
			{Prefix: pf("10.3.0.0/16"), AS: 64496, Category: 4, Line: 1},
			{Prefix: pf("2001:db8::/32"), AS: 64511, Category: 3, Descr: "임시", Line: 2}, // 옮김 (버릴 AS)
			{Prefix: pf("2001:db9::/32"), AS: 1237, Category: 3, Descr: "고객", Line: 4},  // 옮김 (같은 AS 로)
			{Prefix: pf("10.9.0.0/16"), AS: 9, Category: 3, Line: 5},                    // IPv4 = 그대로
			{Prefix: pf("192.0.2.0/24"), AS: 1, Category: 1, Line: 3},                   // KISA 밖, 경로 없음
		},
		Routes: map[prefixKey]bool{
			{pf("10.0.1.0/24"), 100}:     true,
			{pf("10.0.2.0/24"), 100}:     true,
			{pf("10.0.2.0/24"), 200}:     true, // MOAS
			{pf("10.3.1.0/24"), 999}:     true, // 기존 reg 안
			{pf("10.0.0.0/8"), 300}:      true, // 할당보다 넓음
			{pf("2001:db8:1::/48"), 500}: true,
		},
	}
	in.Move, _ = parseKRMove("3:v6:64511")
	res := buildKRWatch(in)
	var got []string
	for _, l := range res.Lines {
		got = append(got, l.Kind+" "+l.Prefix.String()+" "+itoa(l.AS)+" "+itoa(uint32(l.Cat))+" "+l.Descr)
	}
	want := []string{
		"del 2001:db8::/32 64511 3 임시",
		"del 2001:db9::/32 1237 3 고객",
		"reg 2001:db9::/32 1237 7 고객",
		"reg 10.0.1.0/24 100 7 가",
		"reg 10.0.2.0/24 100 7 가",
		"reg 10.0.2.0/24 200 7 가",
		"reg 2001:db8:1::/48 500 7 라",
		"reg 10.0.0.0/16 100 7 가",
		"reg 10.1.0.0/16 100 7 가",
		"reg 10.2.0.0/16 0 7 나",
		"reg 2001:db8::/32 500 7 라",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("줄 :\n%s", strings.Join(got, "\n"))
	}
	st := res.Stat
	if st["covered"] != 1 || st["wide"] != 1 || st["alloc0"] != 1 || st["alarm"] != 1 || st["alarm-new"] != 0 { // 경보 = 기존 reg 안의 10.3.1.0/24 AS999
		t.Errorf("셈 : %v", st)
	}
	rv := strings.Join(res.Review, "\n")
	if !strings.Contains(rv, "notkr\t192.0.2.0/24") || !strings.Contains(rv, "noroute\t192.0.2.0/24") || strings.Contains(rv, "2001:db8::/32") {
		t.Errorf("점검 :\n%s", rv)
	}
}

func TestParseKRMove(t *testing.T) {
	m, err := parseKRMove("3:v6:64511,1")
	if err != nil || m.Cat != 3 || m.Fam != 6 || !m.Drop[64511] || !m.Drop[1] {
		t.Fatalf("%+v %v", m, err)
	}
	for _, bad := range []string{"3", "x:v6", "3:v5", "3:v6:x", "0:all"} {
		if _, err := parseKRMove(bad); err == nil {
			t.Errorf("%q 오류여야 함", bad)
		}
	}
}

func itoa(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// -import-watch 파일 읽기 (del 줄, undo)
func TestReadWatchOps(t *testing.T) {
	f := filepath.Join(t.TempDir(), "kr.tsv")
	os.WriteFile(f, []byte("# 머리\ndel\t2001:db8::/32\t64511\t3\t임시\nreg\t10.0.0.0/16\t100\t7\t가\ndel\twhite\t2402:540::/32\t132996\t3\t해외\n"), 0o644)
	ops, err := readWatchOps(f, false)
	if err != nil || len(ops) != 3 || ops[0].add || ops[0].kind != "reg" || ops[0].e.AS != 64511 || !ops[1].add || ops[2].add || ops[2].kind != "white" {
		t.Fatalf("%+v %v", ops, err)
	}
	ops, _ = readWatchOps(f, true)
	if !ops[0].add || ops[1].add {
		t.Errorf("undo : %+v", ops)
	}
}
