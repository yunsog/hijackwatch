// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// 언어 고르기 : ?lang > 쿠키 > 설정 ko / en > Accept-Language
func TestPickLang(t *testing.T) {
	cases := []struct {
		url, cookie, al, def, want string
	}{
		{"/", "", "", "auto", "en"},
		{"/", "", "ko-KR,ko;q=0.9,en;q=0.8", "auto", "ko"},
		{"/", "", "en-US,en;q=0.9,ko;q=0.8", "auto", "en"},
		{"/", "", "en-US", "ko", "ko"},   // 설정이 브라우저 언어보다 먼저
		{"/", "en", "ko-KR", "ko", "en"}, // 쿠키가 설정보다 먼저
		{"/?lang=ko", "en", "", "en", "ko"},
		{"/?lang=xx", "", "", "ko", "ko"}, // 모르는 값은 무시
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", c.url, nil)
		if c.cookie != "" {
			r.Header.Set("Cookie", "lang="+c.cookie)
		}
		if c.al != "" {
			r.Header.Set("Accept-Language", c.al)
		}
		if got := pickLang(r, c.def); got != c.want {
			t.Errorf("%+v : %s", c, got)
		}
	}
}

// 사전 두 벌의 키가 같고, 틀에서 부르는 키 ({{T "키"}}) 가 모두 사전에 있음
func TestDictKeys(t *testing.T) {
	ko, en := dict["ko"], dict["en"]
	for k := range ko {
		if _, ok := en[k]; !ok {
			t.Errorf("en 에 없는 키 %q", k)
		}
	}
	for k := range en {
		if _, ok := ko[k]; !ok {
			t.Errorf("ko 에 없는 키 %q", k)
		}
	}
	re := regexp.MustCompile(`\{\{-? *T "([^"]+)"|\(T "([^"]+)"\)`)
	for _, m := range re.FindAllStringSubmatch(webCSS+webHTML, -1) {
		if k := m[1] + m[2]; ko[k] == "" && k != "filter_pre" {
			t.Errorf("틀이 부르는 키 %q 가 사전에 없음", k)
		}
	}
	// Go 의 tr(lang, "키") 와 표 헤더 키 (headsOf 의 [2]string, 틀이 T 로 바꿈)
	goRe := regexp.MustCompile(`tr\([a-z.()"]+, "([^"]+)"\)`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "i18n.go" { // i18n.go 는 주석의 보기
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range goRe.FindAllStringSubmatch(string(b), -1) {
			if _, ok := ko[m[1]]; !ok {
				t.Errorf("%s : tr 키 %q 가 사전에 없음", f, m[1])
			}
		}
	}
	for _, hs := range [][][2]string{watchHeads, susHeads, closedHeads} {
		for _, h := range hs {
			if _, ok := ko[h[1]]; !ok {
				t.Errorf("표 헤더 키 %q 가 사전에 없음", h[1])
			}
		}
	}
	for _, k := range []string{"u_kind_person", "u_kind_group", "u_kind_token", "period_t", "tag_other"} { // 글을 이어 만드는 키
		if _, ok := ko[k]; !ok {
			t.Errorf("키 %q 가 사전에 없음", k)
		}
	}
}

// ?lang=en = 영어로 그리고 쿠키를 남김, 다음 요청은 쿠키로 영어
func TestWebLang(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	h := d.apiHandler()
	get := func(url, cookie string) (string, []string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s : %d", url, w.Code)
		}
		return w.Body.String(), w.Result().Header.Values("Set-Cookie")
	}
	b, sc := get("/?lang=en", "")
	if !slices.ContainsFunc(sc, func(c string) bool { return strings.HasPrefix(c, "lang=en;") }) {
		t.Errorf("쿠키 없음 : %v", sc)
	}
	for _, w := range []string{`<html lang="en">`, ">Dashboard</a>", `<a class="sw on" href="?lang=en" lang="en">English</a>`} {
		if !strings.Contains(b, w) {
			t.Errorf("?lang=en : %q 없음", w)
		}
	}
	b, sc = get("/", "lang=en")
	if len(sc) != 0 || !strings.Contains(b, ">Dashboard</a>") {
		t.Errorf("쿠키 lang=en : 영어 아님 (Set-Cookie %v)", sc)
	}
	b, _ = get("/", "")
	if !strings.Contains(b, ">대시보드</a>") || !strings.Contains(b, `<html lang="ko">`) {
		t.Errorf("설정 lang = ko : 한국어 아님")
	}
}
