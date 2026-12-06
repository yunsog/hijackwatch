// SPDX-License-Identifier: Apache-2.0

package main

// irr_test.go : RPSL 해석 (as-set 은 건너뜀), IRR 판정, IRR 설정, FTP 받기 시험 (값은 문서용 AS / 주소)

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testRPSL = `# 머리 주석
% 이것도 주석

route:          203.0.113.0/24
descr:          시험 # 끝 주석
origin:         as64501
source:         TEST

ROUTE:  203.0.113.0/24
origin: AS64501
+
remarks: 같은 (prefix, origin, source) = 겹침

route6:   2001:db8::/32
origin:   AS64502   # 주석
route:    198.051.100.000/22
origin:   AS64503
route:    192.0.2.0/24
origin:   AS64504
origin:   AS64505

route:    192.0.2.0/24
descr:    origin 없음

route:    2001:db8:1::/48
origin:   AS64506

route-set: RS-BIG
members:  192.0.2.0/24
members:  198.51.100.0/24

as-set:   AS-TOP
members:  AS64501, AS-MID,
          AS64502
mbrs-by-ref: ANY

as-set:   as-mid
members:  AS64503, AS-TOP, AS-NONE
`

func testIRR(t *testing.T) *IRR {
	x := NewIRR([]IRRSource{{Name: "AUTH", Auth: true}, {Name: "OTHER"}})
	if err := x.LoadRPSL(strings.NewReader(testRPSL), 0); err != nil {
		t.Fatal(err)
	}
	other := "route: 203.0.113.0/24\norigin: AS64599\n\nroute: 100.64.0.0/10\norigin: AS64598\n"
	if err := x.LoadRPSL(strings.NewReader(other), 1); err != nil {
		t.Fatal(err)
	}
	return x
}

func TestLoadRPSL(t *testing.T) {
	x := testIRR(t)
	st := x.Stat[0]
	// route : 203.0.113.0/24 (1, 겹침 1), 198.51.100.0/22 (앞 0 마디), 192.0.2.0/24 origin 둘 (2) = 4
	// route6 : 2001:db8::/32. 2001:db8:1::/48 는 route 가 아니라 route6 이어야 함 = 버림
	if st.Routes != 4 || st.Route6 != 1 || st.Dup != 1 || st.Bad != 2 {
		t.Fatalf("셈 : %+v", st)
	}
	if rs := routesAt(x, "198.51.100.0/22"); len(rs) != 1 || rs[0].Origin != 64503 {
		t.Errorf("앞 0 마디 : %v", rs)
	}
	if rs := routesAt(x, "2001:db8::/32"); len(rs) != 1 || rs[0].Origin != 64502 {
		t.Errorf("route6 끝 주석 : %v", rs)
	}
	if x.Len() != 7 { // AUTH 5 + OTHER 2
		t.Errorf("as-set / route-set 은 건너뜀 : %d", x.Len())
	}
}

func TestIRRLookup(t *testing.T) {
	x := testIRR(t)
	res, ok := x.Lookup(netip.MustParsePrefix("203.0.113.0/24"), 64501)
	if !ok || !res.Exact || res.Match != 1 || res.Others != 1 || !res.MatchAuth || res.OthersAuth {
		t.Errorf("같은 prefix : %+v", res)
	}
	if s := x.Describe(res.Prefix, 64501, false); s != "AS64599 (OTHER)" {
		t.Errorf("Describe : %q", s)
	}
	res, ok = x.Lookup(netip.MustParsePrefix("203.0.113.128/25"), 64509)
	if !ok || res.Exact || res.Match != 0 || res.Others != 2 || !res.OthersAuth {
		t.Errorf("덮는 prefix : %+v", res)
	}
	if _, ok := x.Lookup(netip.MustParsePrefix("10.0.0.0/8"), 1); ok {
		t.Error("없는데 찾음")
	}
}

func TestJudgeIRR(t *testing.T) {
	j := testJudge(t)
	j.irr = testIRR(t)
	buf := make([]string, 0, maxFields)
	check := func(set map[int]string) Verdict {
		r, err := ParseRoute(mkLine(set), buf)
		if err != nil {
			t.Fatal(err)
		}
		return j.Check(&r)
	}
	// 198.51.100.0/23 : RPKI VRP 64502 (testRPKI) -> origin 64503 은 invalid, IRR 은 64503 일치 -> 11-27 사용자 : IRR 도 셈 (RPKI 값과 상관없이)
	if v := check(map[int]string{10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"}); v.Score != scoreInvalidAS+scoreIRRMatch || v.IRR != "match" {
		t.Errorf("RPKI invalid + IRR 일치 : %+v", v)
	}
	// 100.64.1.0/24 : RPKI not-found, 덮는 RADB 계열 객체 (64598) 만 -> 충돌 (11-26 : 같은 prefix / RIR 과 같은 점수)
	if v := check(map[int]string{10: "100.64.1.0", 16: "64509", 14: " 64509"}); v.Score != scoreIRRConflict || v.IRR != "conflict" {
		t.Errorf("덮는 nonauth 충돌 : %+v", v)
	}
	// 2001:db8::/32 : not-found, RIR 같은 prefix 에 64502 -> 64509 는 충돌, 64502 는 일치
	if v := check(map[int]string{10: "2001:db8::", 11: "32", 12: "0", 16: "64509", 14: " 64509"}); v.Score != scoreIRRConflict || scoreIRRConflict != 50 {
		t.Errorf("같은 prefix auth 충돌 : %+v", v)
	}
	if v := check(map[int]string{10: "2001:db8::", 11: "32", 12: "0", 16: "64502", 14: " 64502"}); v.Score != scoreIRRMatch || scoreIRRMatch != -20 {
		t.Errorf("auth 일치 : %+v", v)
	}
}

func TestConfigIRR(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.conf")
	os.WriteFile(p, []byte("[irr]\ndir = /x\nsource.ripe = auth, https://a/r.gz,\n   https://a/r6.gz\nsource.RADB = nonauth, ftp://b/radb.db.gz\n"), 0o644)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.IRRSources) != 2 || c.IRRSources[0].Name != "RIPE" || !c.IRRSources[0].Auth || len(c.IRRSources[0].URLs) != 2 || c.IRRSources[1].Auth {
		t.Errorf("source : %+v", c.IRRSources)
	}
	for _, bad := range []string{"source.X = maybe, https://a\n", "source.X = auth\n", "source.X = auth, file:///etc/passwd\n", "source.a/b = auth, https://a\n"} {
		os.WriteFile(p, []byte("[irr]\n"+bad), 0o644)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("오류여야 함 : %q", bad)
		}
	}
}

func TestPassiveReply(t *testing.T) {
	if p, err := parseEPSV("229 Entering Extended Passive Mode (|||6446|)"); err != nil || p != 6446 {
		t.Errorf("EPSV %d %v", p, err)
	}
	if p, err := parsePASV("227 Entering Passive Mode (192,0,2,1,25,10)"); err != nil || p != 25*256+10 {
		t.Errorf("PASV %d %v", p, err)
	}
	for _, bad := range []string{"(|||0|)", "(|||70000|)", "(|||x|)"} {
		if _, err := parseEPSV(bad); err == nil {
			t.Errorf("EPSV 오류여야 함 %q", bad)
		}
	}
	if _, err := parsePASV("(1,2,3,4,300,1)"); err == nil {
		t.Error("PASV 포트 범위")
	}
}

// fakeFTP : 파일 하나를 주는 가짜 FTP 서버 (EPSV 는 거절해 PASV 로 가게)
func fakeFTP(t *testing.T, body []byte) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		fmt.Fprint(c, "220-어서 오세요\r\n220 준비\r\n")
		var dl net.Listener
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.Fields(line)[0]
			switch cmd {
			case "USER":
				fmt.Fprint(c, "331 비밀번호\r\n")
			case "PASS":
				fmt.Fprint(c, "230 들어옴\r\n")
			case "TYPE":
				fmt.Fprint(c, "200 2 진\r\n")
			case "EPSV":
				fmt.Fprint(c, "500 모름\r\n")
			case "PASV":
				dl, _ = net.Listen("tcp", "127.0.0.1:0")
				port := dl.Addr().(*net.TCPAddr).Port
				fmt.Fprintf(c, "227 Entering Passive Mode (10,0,0,1,%d,%d)\r\n", port/256, port%256) // 주소는 무시되어야 함
			case "RETR":
				d, err := dl.Accept()
				if err != nil {
					return
				}
				fmt.Fprint(c, "150 보냄\r\n")
				d.Write(body)
				d.Close()
				dl.Close()
				fmt.Fprint(c, "226-끝\r\n226 다 보냄\r\n")
			case "QUIT":
				fmt.Fprint(c, "221 안녕\r\n")
				return
			}
		}
	}()
	return "ftp://" + ln.Addr().String() + "/radb/dbase/test.db.gz"
}

func TestFTPGet(t *testing.T) {
	body := bytes.Repeat([]byte("route: 192.0.2.0/24\n"), 1000)
	var buf bytes.Buffer
	n, err := ftpGet(fakeFTP(t, body), &buf, 1<<20, 10e9)
	if err != nil || n != int64(len(body)) || !bytes.Equal(buf.Bytes(), body) {
		t.Fatalf("받기 : %d %v", n, err)
	}
	buf.Reset()
	if _, err := ftpGet(fakeFTP(t, body), &buf, 100, 10e9); err == nil {
		t.Error("크기 상한을 넘었는데 오류 아님")
	}
}

// routesAt : 같은 prefix 의 route 객체 목록
func routesAt(x *IRR, p string) []IRRRoute {
	var out []IRRRoute
	x.routes.Each(netip.MustParsePrefix(p), func(r IRRRoute) bool { out = append(out, r); return true })
	return out
}
