// SPDX-License-Identifier: Apache-2.0

package main

// compare_test.go : 기존 열린 행과 나란히 비교 시험

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompare(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.tsv")
	recent := time.Now().Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
	os.WriteFile(old, []byte("203.0.113.0/24\t64509\t192.0.2.1\t198.51.100.1\t0\t"+recent+"\n"+ // 둘 다
		"203.0.113.0/24\t64509\t192.0.2.9\t198.51.100.1\t1\t2026-10-29 06:46:24\n"+ // 기존에만, 오래됨
		"203.0.113.240/28\t64506\t\t198.51.100.103\t1\t2026-10-29 06:46:24\n"+ // router 빈칸
		"틀린 줄\n"), 0o644)
	j := testJudge(t)
	es := NewEvents()
	buf := make([]string, 0, maxFields)
	for _, set := range []map[int]string{{16: "64509", 14: " 64502 64509"}, {16: "64509", 14: " 64502 64509", 7: "198.51.100.2"}} {
		r, _ := ParseRoute(mkLine(set), buf)
		v := j.Check(&r)
		es.Route(&r, &v)
	}
	ev := filepath.Join(dir, "events.json")
	if err := es.Save(ev); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runCompare(old, ev, &out); err != nil {
		t.Fatal(err)
	}
	s := strings.Join(strings.Fields(out.String()), " ") // 칸 맞춤 공백은 보지 않음
	for _, want := range []string{"legacy open rows 3 (bad lines 1, whitelisted 2)", "both 1 (whitelist status differs 0), legacy only 2, hijackwatch only 1", "over 7 days 2", "router (blank)"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q 없음 :\n%s", want, s)
		}
	}
}
