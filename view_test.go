// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// [view] 는 12-01 부터 안 씀 = 설정에 남아 있어도 건너뛰고 시작함
func TestConfigViews(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(p, []byte("[view]\nview.skb = 팀 A : 1, 2\ndefault = skb\n[http]\ncategory.1 = 가\ncategory.2 = 나\n"), 0o644)
	if _, err := LoadConfig(p); err != nil {
		t.Fatal(err)
	}
}

// 구분이 정해지지 않은 사람 = 전체 (구분 번호 순 + 국제), 화면 고르기 단추 없음, 주소의 view 는 보지 않음
func TestWebViews(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망", 2: "남의망"}
	j.cfg.AlarmCategories = map[int]bool{1: true}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents(), routerNames: map[netip.Addr]string{}}
	buf := make([]string, 0, maxFields)
	for _, set := range []map[int]string{{16: "64509", 14: " 64502 64509"}, {10: "198.51.100.0", 11: "23", 16: "64503", 14: " 64503"}} {
		r, _ := ParseRoute(mkLine(set), buf) // 구분 1 경보 + 국제 high
		v := j.Check(&r)
		d.es.Route(&r, &v)
	}
	h := d.apiHandler()
	get := func(url string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	names := func(body string) string {
		var out []string
		for _, s := range strings.Split(body, `class="hj-name">`)[1:] {
			n, _, _ := strings.Cut(s, "<")
			out = append(out, n)
		}
		return strings.Join(out, ",")
	}
	for _, url := range []string{"/", "/?view=two"} {
		b := get(url)
		if n := names(b); n != "우리망,남의망,국제" {
			t.Errorf("%s 구분 줄 : %s", url, n)
		}
		for _, w := range []string{"하이제킹 2 건 감지", `data-def="1"`, `data-spk-key="hw-spk"`, `href="/watch?cat=1&v=4"`, `href="/suspects?v=4"`} {
			if !strings.Contains(b, w) {
				t.Errorf("%s : %q 없음", url, w)
			}
		}
		lb, _, _ := strings.Cut(b, `id="seg-lang"`) // 한국어 / English 단추는 지금 주소 그대로 (+ lang) = 빼고 봄
		_, la, _ := strings.Cut(b, `English</a>`)
		for _, w := range []string{`id="seg-view"`, "hwViewGo", "view=two"} {
			if strings.Contains(lb+la, w) {
				t.Errorf("%s : %q 가 남음", url, w)
			}
		}
	}
}

// Guest (로그인 안 됨, 12-01) = [auth] guest 의 구분 (국내 / 국제) 만, 바꾸기 / 다른 화면 / API 는 막힘.
// Viewer = 다 보임, Operator = 그룹의 구분만 + 분석 / 이력 (설정 / API 없음)
func TestWebGuest(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망", 7: "국내"}
	j.cfg.Embeds = []EmbedDef{{Key: "k", Title: "k", URL: "https://k/app#/view/x?embed=true", Height: 180, Role: roleViewer}}
	j.cfg.Guest = &ViewDef{Key: "guest", Name: "Guest", Cats: []int{7}, World: true}
	j.cfg.Groups = []ViewDef{{Key: "dom", Name: "국내 운영", Cats: []int{7}, World: true}}
	if err := j.cfg.checkViewDefs(); err != nil {
		t.Fatal(err)
	}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	viewer := &account{ID: "v1", Kind: kindPerson, Role: roleViewer, Gen: 1}
	op := &account{ID: "op1", Kind: kindPerson, Role: roleOperator, Group: "dom", Gen: 1}
	authOn(d, viewer, op)
	h := d.apiHandler()
	do := func(method, url string, a *account) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, url, nil)
		r.RemoteAddr = "127.0.0.1:1"
		if a != nil {
			r.AddCookie(sessCookie(d, a))
		}
		h.ServeHTTP(w, r)
		b, _ := io.ReadAll(w.Body)
		return w.Code, string(b)
	}
	for _, c := range []struct {
		method, url string
		guest, op   int
	}{
		{"GET", "/", 200, 200}, {"GET", "/watch?cat=7&v=4", 200, 200}, {"GET", "/suspects?v=4", 200, 200}, {"GET", "/check?prefix=192.0.2.0/24", 200, 200},
		{"GET", "/history?k=world", 200, 200}, {"GET", "/history?cat=7", 200, 200}, {"GET", "/login", 200, 303},
		{"GET", "/watch?cat=1&v=4", 303, 403}, {"GET", "/prefix?cat=1&pr=192.0.2.0/24&as=1", 303, 403}, {"GET", "/history", 303, 403},
		{"GET", "/invalid", 303, 200}, {"GET", "/aspa", 303, 200}, {"GET", "/settings", 303, 403}, {"GET", "/users", 303, 403}, {"GET", "/api/status", 403, 403},
		{"POST", "/prefix", 403, 403}, {"POST", "/settings", 403, 403},
	} {
		if code, _ := do(c.method, c.url, nil); code != c.guest {
			t.Errorf("Guest %s %s : %d, 바람 %d", c.method, c.url, code, c.guest)
		}
		if code, _ := do(c.method, c.url, op); code != c.op {
			t.Errorf("Operator %s %s : %d, 바람 %d", c.method, c.url, code, c.op)
		}
	}
	// Guest 대시보드 = 국내 + 국제 줄, 분석 / 설정 메뉴 / 바깥 화면 카드 (role viewer) 없음, 로그인 단추
	_, body := do("GET", "/?view=a", nil)
	for _, s := range []string{`data-key="7"`, `data-key="world"`, ">국제</a>", `href="/login"`} {
		if !strings.Contains(body, s) {
			t.Errorf("Guest 대시보드 : %q 없음", s)
		}
	}
	for _, s := range []string{`data-key="1"`, `href="/settings`, `id="seg-view"`, `<iframe class="embed"`, "view=guest", `href="/history`} {
		if strings.Contains(body, s) {
			t.Errorf("Guest 대시보드 : %q 가 남음", s)
		}
	}
	// Operator 대시보드 = 그룹 줄, 분석 / 이력 (첫 구분) 은 있고 설정 / 계정 없음, 이름 + 로그아웃
	_, body = do("GET", "/", op)
	for _, s := range []string{`data-key="7"`, `href="/history?cat=7"`, `href="/invalid?v=all"`, `<span>op1</span><small>Operator dom</small>`, `action="/logout"`} {
		if !strings.Contains(body, s) {
			t.Errorf("Operator 대시보드 : %q 없음", s)
		}
	}
	for _, s := range []string{`data-key="1"`, `href="/settings`, `href="/users"`, `id="seg-view"`} {
		if strings.Contains(body, s) {
			t.Errorf("Operator 대시보드 : %q 가 남음", s)
		}
	}
	// Viewer = 다 보임 (설정 / 계정 / 바꾸기는 없음)
	if _, body := do("GET", "/", viewer); !strings.Contains(body, `data-key="1"`) || strings.Contains(body, `id="seg-view"`) || strings.Contains(body, `href="/settings`) {
		t.Error("Viewer 대시보드 : 우리망 줄 없음 또는 화면 고르기 / 설정 메뉴가 보임")
	}
	if code, _ := do("GET", "/api/status", viewer); code != 200 {
		t.Errorf("Viewer API : %d", code)
	}
	if code, _ := do("GET", "/settings", viewer); code != 403 {
		t.Errorf("Viewer 설정 : %d", code)
	}
	// 그룹이 설정에서 사라진 Operator = Guest 범위
	d.cfg.Groups = nil
	if code, _ := do("GET", "/invalid", op); code != 303 {
		t.Errorf("그룹 없는 Operator : %d", code)
	}
}

// 손님 이력 상세 : 허용 검사가 본 cat 만 (11-28 점검 : 상세가 구분을 거르지 않아 다른 구분 / Whitelist / 실제 하이제킹 줄이 보였음)
func TestDetailWhere(t *testing.T) {
	for _, c := range []struct {
		k, ep      string
		cat        int
		table, sql string
		n          int
	}{
		{"alert", "", 0, "event", "watch = 1 AND white = ? AND time_end IS NOT NULL AND prefix = ? AND origin = ?", 3},
		{"alert", "", 7, "event", "watch = 1 AND white = ? AND time_end IS NOT NULL AND prefix = ? AND origin = ? AND watch_category = ?", 4},
		{"white", "", 7, "event", "watch = 1 AND white = ? AND time_end IS NOT NULL AND prefix = ? AND origin = ? AND watch_category = ?", 4},
		{"real", "", 7, "incident", "prefix = ? AND origin = ? AND category = ?", 3},
		{"world", "12", 7, "event", "watch = 0 AND time_end IS NOT NULL AND prefix = ? AND origin = ? AND episode = ?", 3},
		{"world", "1 OR 1=1", 0, "event", "watch = 0 AND time_end IS NOT NULL AND prefix = ? AND origin = ?", 2},
	} {
		table, sql, args := detailWhere(c.k, c.cat, "192.0.2.0/24", 64501, c.ep)
		if table != c.table || sql != c.sql || len(args) != c.n {
			t.Errorf("%s cat %d : %s %s %v", c.k, c.cat, table, sql, args)
		}
	}
}
