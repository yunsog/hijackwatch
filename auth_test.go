// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func init() { pwIter = 1000 } // 시험은 빨리

// authOn : 로그인을 켜고 계정을 메모리에 (DB 없이)
func authOn(d *daemon, list ...*account) {
	d.cfg.AuthOn = true
	d.sessKey = []byte("0123456789abcdef0123456789abcdef")
	d.accts.Store(newAccountSet(list))
}

// sessCookie : 그 계정의 로그인 쿠키
func sessCookie(d *daemon, a *account) *http.Cookie {
	return &http.Cookie{Name: cookieSess, Value: d.sessionValue(a, false, time.Now())}
}

// 누구인지 : 쿠키 > 토큰 > Guest, 위조 / 만료 / 세대 / 사용 중지 / 틀린 토큰 = Guest
func TestWho(t *testing.T) {
	j := testJudge(t)
	j.cfg.Guest = &ViewDef{Key: "guest", Cats: []int{7}, World: true}
	j.cfg.Groups = []ViewDef{{Key: "skb", Name: "SKB", Cats: []int{1, 2}, World: true}}
	j.cfg.Session = time.Hour
	d := &daemon{cfg: j.cfg}
	if w := d.whoOf(httptest.NewRequest("GET", "/", nil)); !w.Open || w.Role != roleAdmin {
		t.Errorf("로그인 끔 = 누구나 Admin : %+v", w)
	}
	tok := newToken()
	adm := &account{ID: "adm", Kind: kindPerson, Role: roleAdmin, Gen: 3}
	op := &account{ID: "skb-web", Kind: kindToken, Role: roleOperator, Group: "skb", Gen: 1, TokenHash: hashToken(tok)}
	off := &account{ID: "off", Kind: kindPerson, Role: roleViewer, Gen: 1, Disabled: true}
	authOn(d, adm, op, off)
	who := func(cookie, auth string) *Who {
		r := httptest.NewRequest("GET", "/", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: cookieSess, Value: cookie})
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return d.whoOf(r)
	}
	now := time.Now()
	good := d.sessionValue(adm, false, now)
	if w := who(good, "Bearer "+tok); w.ID != "adm" || w.Role != roleAdmin || w.Token {
		t.Errorf("쿠키가 토큰보다 먼저 : %+v", w)
	}
	if w := who("", "bearer "+tok); w.ID != "skb-web" || w.Role != roleOperator || !w.Token || w.Scope == nil || w.Scope.Key != "skb" {
		t.Errorf("토큰 = Operator skb : %+v", w)
	}
	old := *adm
	old.Gen = 2
	forged := strings.Replace(good, ".", "x.", 1)
	for name, c := range map[string]string{
		"위조": forged, "세대 (로그아웃 / 비밀번호 바꿈)": d.sessionValue(&old, false, now), "만료": d.sessionValue(adm, false, now.Add(-2*time.Hour)),
		"사용 중지": d.sessionValue(off, false, now), "토큰 계정 이름의 쿠키": d.sessionValue(op, false, now), "로그인 중 쿠키": d.preValue(adm, "otp", false, now),
	} {
		if w := who(c, ""); w.Role != roleGuest || w.Scope != j.cfg.Guest {
			t.Errorf("%s 쿠키 = Guest : %+v", name, w)
		}
	}
	for _, a := range []string{"Bearer " + tok + "x", "Basic " + tok, "Bearer "} {
		if w := who("", a); w.Role != roleGuest {
			t.Errorf("토큰 %q = Guest : %+v", a, w)
		}
	}
	// 다른 키로 서명한 쿠키
	d2 := &daemon{cfg: j.cfg, sessKey: []byte("another-key-another-key-another-")}
	if _, ok := d.unsign(d2.sign("s|adm|3|9999999999")); ok {
		t.Error("다른 키 서명")
	}
	// 로그인 중 쿠키 : 단계 / 만료
	if p, ok := d.parsePre(d.preValue(adm, "otpset", true, now), now); !ok || p.ID != "adm" || p.Gen != 3 || p.Stage != "otpset" || !p.Long {
		t.Errorf("로그인 중 쿠키 : %+v %v", p, ok)
	}
	if _, ok := d.parsePre(d.preValue(adm, "otp", false, now), now.Add(preLife+time.Second)); ok {
		t.Error("로그인 중 쿠키 만료")
	}
	if _, ok := d.parsePre(good, now); ok {
		t.Error("로그인 쿠키를 로그인 중 쿠키로")
	}
}

// 토큰으로 API / 바꾸기 (앞단이 Authorization 을 붙이는 경우와 같음)
func TestTokenAPI(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망"}
	j.cfg.Groups = []ViewDef{{Key: "a", Name: "A", Cats: []int{1}, World: true}}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	tv, to := newToken(), newToken()
	authOn(d, &account{ID: "script", Kind: kindToken, Role: roleViewer, TokenHash: hashToken(tv)},
		&account{ID: "front", Kind: kindToken, Role: roleOperator, Group: "a", TokenHash: hashToken(to)})
	h := d.apiHandler()
	do := func(method, url, tok string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, url, nil)
		r.RemoteAddr = "127.0.0.1:1"
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		method, url, tok string
		code             int
	}{
		{"GET", "/api/status", "", 403}, {"GET", "/api/status", tv, 200}, {"GET", "/api/status", to, 403},
		{"GET", "/watch?cat=1&v=4", to, 200}, {"GET", "/password", to, 403}, {"GET", "/password", tv, 403}, {"GET", "/", "", 303},
	} {
		if code := do(c.method, c.url, c.tok); code != c.code {
			t.Errorf("%s %s (%s) : %d, 바람 %d", c.method, c.url, c.tok[:min(len(c.tok), 6)], code, c.code)
		}
	}
	// 토큰으로 들어온 사람 = 로그아웃 대신 로그인 단추 (다른 계정으로, 쿠키가 토큰보다 먼저), 로그인 화면은 열림
	for url, want := range map[string]string{"/": `href="/login" title="다른 계정으로 로그인`, "/login": `name="pw"`} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("Authorization", "Bearer "+to)
		h.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), `action="/logout"`) {
			t.Errorf("토큰 사람 %s : %d", url, w.Code)
		}
	}
	// 그 밖 주소 ([http] allow) 는 토큰이 있어도 막힘
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/status", nil)
	r.RemoteAddr = "192.0.2.99:1"
	r.Header.Set("Authorization", "Bearer "+tv)
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("허용 주소 밖 : %d", w.Code)
	}
}

// 임시 비밀번호 = /password 만, 나머지는 그리로
func TestPwReset(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	a := &account{ID: "new1", Kind: kindPerson, Role: roleAdmin, Gen: 1, PwReset: true}
	authOn(d, a)
	h := d.apiHandler()
	for url, code := range map[string]int{"/": 303, "/settings": 303, "/password": 200} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", url, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.AddCookie(sessCookie(d, a))
		h.ServeHTTP(w, r)
		if w.Code != code || (code == 303 && w.Header().Get("Location") != "password") {
			t.Errorf("%s : %d %s", url, w.Code, w.Header().Get("Location"))
		}
		if url == "/password" && !strings.Contains(w.Body.String(), "임시 비밀번호입니다") {
			t.Error("임시 비밀번호 안내 없음")
		}
	}
}

// 비밀번호 : 같은 것만 맞음, 저장 꼴, 새 비밀번호 규칙
func TestPassword(t *testing.T) {
	h, err := hashPassword("correct horse battery")
	if err != nil || !strings.HasPrefix(h, "pbkdf2-sha256$1000$") {
		t.Fatalf("%s %v", h, err)
	}
	h2, _ := hashPassword("correct horse battery")
	if h == h2 {
		t.Error("salt 가 같음")
	}
	if !checkPassword(h, "correct horse battery") || checkPassword(h, "correct horse batterY") || checkPassword("", "") || checkPassword("pbkdf2-sha256$x$y$z", "a") {
		t.Error("checkPassword")
	}
	for pw, ok := range map[string]bool{"short12": false, "long1234": true, "admin123": false, "가나다라마바사아": true} {
		if err := checkNewPassword(pw, "admin123"); (err == nil) != ok {
			t.Errorf("%q : %v", pw, err)
		}
	}
	for id, ok := range map[string]bool{"admin": true, "skb-web": true, "a": false, "Admin": false, "-x": false, "a b": false, strings.Repeat("a", 33): false} {
		if err := checkID(id); (err == nil) != ok {
			t.Errorf("ID %q : %v", id, err)
		}
	}
}

// TOTP : RFC 6238 부록 B (SHA-1, 키 "12345678901234567890") 의 8 자리 중 뒤 6 자리
func TestTOTP(t *testing.T) {
	key := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode(key, ts/totpStep); got != want {
			t.Errorf("%d : %s, 바람 %s", ts, got, want)
		}
	}
	secret := b32.EncodeToString(key)
	now := time.Unix(1111111111, 0)
	if s := totpCheck(secret, "050 471", now, 0); s != 1111111111/30 {
		t.Errorf("맞는 코드 : %d", s)
	}
	if s := totpCheck(secret, "081804", now, 0); s != 1111111109/30 {
		t.Errorf("앞 칸 코드 : %d", s)
	}
	if s := totpCheck(secret, "050471", now, 1111111111/30); s != 0 {
		t.Error("이미 쓴 코드")
	}
	if s := totpCheck(secret, "000000", now, 0); s != 0 {
		t.Error("틀린 코드")
	}
	if s := totpCheck(secret, "050471", now.Add(2*time.Minute), 0); s != 0 {
		t.Error("2 분 지난 코드")
	}
	if u := otpURL("hijackwatch", "adm", "ABC"); u != "otpauth://totp/hijackwatch:adm?algorithm=SHA1&digits=6&issuer=hijackwatch&period=30&secret=ABC" {
		t.Error(u)
	}
	if q := string(qrSVG(otpURL("hijackwatch", "adm", newOTPSecret()))); !strings.HasPrefix(q, `<svg class="qr"`) || !strings.Contains(q, "h1v1h-1z") {
		t.Error("QR")
	}
	if len(newOTPSecret()) != 32 {
		t.Error("비밀 키 길이")
	}
}

// 구분 제한 조건 (실제 하이제킹 이력 넣기 / 빼기)
func TestScopeWhere(t *testing.T) {
	g := &ViewDef{Cats: []int{1, 2}}
	if w, a, ok := scopeWhere(nil, false, "c"); w != "" || a != nil || !ok {
		t.Error("nil")
	}
	if w, a, ok := scopeWhere(g, false, "c"); w != " AND c IN (?, ?)" || len(a) != 2 || !ok {
		t.Error(w, a, ok)
	}
	if _, _, ok := scopeWhere(g, true, "c"); ok {
		t.Error("국제 없는 그룹의 국제 줄")
	}
	if _, _, ok := scopeWhere(&ViewDef{World: true}, false, "c"); ok {
		t.Error("구분 없는 그룹의 구분 줄")
	}
}

// 주소마다 실패 : 20 번이면 10 분 막힘
func TestIPFails(t *testing.T) {
	var f ipFails
	now := time.Now()
	for range ipFailMax - 1 {
		f.add("192.0.2.1", now)
	}
	if f.blocked("192.0.2.1", now) {
		t.Error("19 번")
	}
	f.add("192.0.2.1", now)
	if !f.blocked("192.0.2.1", now) || f.blocked("192.0.2.2", now) || f.blocked("192.0.2.1", now.Add(ipFailWindow)) {
		t.Error("20 번 / 다른 주소 / 지난 뒤")
	}
}

// [auth] 설정 : 그룹 / 세션, enable 은 [db] 가 있어야
func TestConfigAuth(t *testing.T) {
	dir := t.TempDir()
	load := func(body string) (*Config, error) {
		p := filepath.Join(dir, "c.conf")
		os.WriteFile(p, []byte("[http]\ncategory.1 = A\ncategory.7 = 국내\n"+body), 0o644)
		return LoadConfig(p)
	}
	c, err := load("[db]\nhost = db.example\n[auth]\nenable = true\nguest = 7, world\ngroup.skb = SKB : 1, 7, world\ngroup.other = Other : 7, world\nsession = 8h\ncookie_secure = true\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.AuthOn || c.Session != 8*time.Hour || !c.CookieSecure || len(c.Groups) != 2 || c.group("skb").Name != "SKB" || !c.group("other").World ||
		strings.Join(c.groupKeys(), ",") != "skb,other" || c.Guest == nil || c.Guest.Cats[0] != 7 {
		t.Errorf("%+v", c)
	}
	for _, bad := range []string{"[auth]\nenable = true\n", "[db]\nhost = x\n[auth]\ngroup.skb = SKB : 3\n", "[auth]\ngroup.A = x : 1\n", "[auth]\nsession = 0\n"} {
		if _, err := load(bad); err == nil {
			t.Errorf("오류여야 : %q", bad)
		}
	}
	if c, err := load("[http]\n"); err == nil && c.AuthOn {
		t.Error("기본은 끔")
	}
}

// 새 계정 값 검사
func TestNewAccount(t *testing.T) {
	cfg := &Config{Groups: []ViewDef{{Key: "skb"}}}
	if a, pw, err := newAccount(cfg, "kim", "admin", "skb", " 김 ", kindPerson); err != nil || a.Group != "" || !a.PwReset || a.Name != "김" || !checkPassword(a.PwHash, pw) {
		t.Errorf("사람 : %+v %v", a, err)
	}
	if a, tok, err := newAccount(cfg, "skb-web", "operator", "skb", "", kindToken); err != nil || a.Kind != kindToken || a.TokenHash != hashToken(tok) || a.PwHash != "" {
		t.Errorf("토큰 : %+v %v", a, err)
	}
	if a, pw, err := newAccount(cfg, "noc", "viewer", "", "", kindGroup); err != nil || a.Kind != kindGroup || a.PwReset || !checkPassword(a.PwHash, pw) || !a.pwLogin() {
		t.Errorf("그룹 : %+v %v", a, err)
	}
	if _, _, err := newAccount(cfg, "x1", "viewer", "", "", "robot"); err == nil {
		t.Error("모르는 종류")
	}
	for _, c := range [][3]string{{"x1", "operator", "skt"}, {"x1", "guest", ""}, {"X", "viewer", ""}} {
		if _, _, err := newAccount(cfg, c[0], c[1], c[2], "", kindPerson); err == nil {
			t.Errorf("오류여야 : %v", c)
		}
	}
	s := newAccountSet([]*account{{ID: "a", Kind: kindPerson, Role: roleAdmin}, {ID: "b", Kind: kindPerson, Role: roleAdmin, Disabled: true}, {ID: "t", Kind: kindToken, Role: roleAdmin}})
	if s.admins() != 1 {
		t.Error("admins")
	}
}

// 실제 DB 로 로그인 처음부터 끝까지 (HJW_TEST_DB = 설정 파일, [db] name 은 hijackwatch_test, account 표를 만들고 끝나면 지움) :
// 임시 비밀번호 -> OTP 등록 -> 새 비밀번호 -> 계정 화면에서 토큰 계정 -> 그 토큰으로 API -> 로그아웃 (옛 쿠키 안 됨) -> 5 번 틀리면 잠금
func TestLoginFlowDB(t *testing.T) {
	conf := os.Getenv("HJW_TEST_DB")
	if conf == "" {
		t.Skip("HJW_TEST_DB 없음")
	}
	cfg, err := LoadConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB.Name = "hijackwatch_test"
	db, err := openDB(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	db.ExecContext(ctx, "DROP TABLE IF EXISTS account")
	defer db.ExecContext(ctx, "DROP TABLE IF EXISTS account")
	j := testJudge(t)
	j.cfg.DB, j.cfg.Session = cfg.DB, time.Hour
	j.cfg.Groups = []ViewDef{{Key: "skb", Name: "SKB", Cats: []int{1}, World: true}}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	d.dbp.Store(newDBWriter(db, time.Hour))
	authOn(d)
	if err := d.reloadAccounts(); err != nil {
		t.Fatal(err)
	}
	a, pw, err := newAccount(d.cfg, "adm", "admin", "", "관리자", kindPerson)
	if err != nil || insertAccount(ctx, db, a) != nil {
		t.Fatal(err)
	}
	if insertAccount(ctx, db, a) == nil {
		t.Error("같은 ID 두 번")
	}
	h := d.apiHandler()
	jar := map[string]string{}
	do := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		r := httptest.NewRequest(method, path, body)
		r.RemoteAddr = "127.0.0.1:1"
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range jar {
			r.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(jar, c.Name)
			} else {
				jar[c.Name] = c.Value
			}
		}
		return w
	}
	code := func(id string) string {
		x, _ := getAccount(ctx, db, id)
		key, _ := b32.DecodeString(x.OTPSecret)
		return totpCode(key, time.Now().Unix()/totpStep)
	}
	if w := do("POST", "/login", url.Values{"step": {"pw"}, "id": {"adm"}, "pw": {"wrong"}}); w.Code != 200 || !strings.Contains(w.Body.String(), "ID 또는 비밀번호가 틀립니다") {
		t.Errorf("틀린 비밀번호 : %d", w.Code)
	}
	// 로그인 쿠키의 Max-Age (0 = 브라우저를 닫으면 지워짐, -1 = 쿠키 없음)
	sessAge := func(w *httptest.ResponseRecorder) int {
		for _, c := range w.Result().Cookies() {
			if c.Name == cookieSess {
				return c.MaxAge
			}
		}
		return -1
	}
	if w := do("POST", "/login", url.Values{"step": {"pw"}, "id": {"ADM"}, "pw": {pw}, "long": {"1"}}); w.Code != 303 || jar[cookiePre] == "" {
		t.Fatalf("비밀번호 : %d", w.Code)
	}
	if w := do("GET", "/login", nil); !strings.Contains(w.Body.String(), "OTP 등록") || !strings.Contains(w.Body.String(), `<svg class="qr"`) {
		t.Error("OTP 등록 화면")
	}
	cs := strings.Split(code("adm"), "") // 화면 스크립트 없이 6 칸 (c) 만
	if w := do("POST", "/login", url.Values{"step": {"otp"}, "c": cs}); w.Code != 303 || w.Header().Get("Location") != "password" || jar[cookieSess] == "" || sessAge(w) != 3600 {
		t.Fatalf("OTP (6 칸, 로그인 상태 유지) : %d %s %d", w.Code, w.Header().Get("Location"), sessAge(w))
	}
	if w := do("GET", "/", nil); w.Code != 303 {
		t.Error("임시 비밀번호 = /password 로")
	}
	if w := do("POST", "/password", url.Values{"new": {"new-password-1"}, "new2": {"new-password-1"}}); w.Code != 303 || sessAge(w) != 3600 {
		t.Fatalf("비밀번호 바꾸기 (로그인 상태 유지 그대로) : %d %d %s", w.Code, sessAge(w), w.Body.String())
	}
	if w := do("GET", "/users", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "adm") {
		t.Fatalf("계정 화면 : %d", w.Code)
	}
	w := do("POST", "/users", url.Values{"action": {"add"}, "id": {"skb-web"}, "kind": {"token"}, "role": {"operator"}, "group": {"skb"}})
	m := regexp.MustCompile(`hwt_[A-Za-z0-9_-]{43}`).FindString(w.Body.String())
	if m == "" {
		t.Fatalf("토큰 계정 : %d", w.Code)
	}
	w = do("POST", "/users", url.Values{"action": {"add"}, "id": {"noc"}, "kind": {"group"}, "role": {"viewer"}})
	gx, _ := getAccount(ctx, db, "noc")
	gpw := ""
	if gx != nil {
		for _, m := range regexp.MustCompile(`<p class="secret">([^<]+)</p>`).FindAllStringSubmatch(w.Body.String(), -1) {
			gpw = m[1]
		}
	}
	if gx == nil || gx.Kind != kindGroup || gpw == "" || !checkPassword(gx.PwHash, gpw) {
		t.Fatalf("그룹 계정 : %+v %d", gx, w.Code)
	}
	if w := do("POST", "/users", url.Values{"action": {"delete"}, "id": {"adm"}}); !strings.Contains(w.Header().Get("Location"), url.QueryEscape("자기 계정")) {
		t.Error("자기 계정 지우기")
	}
	old := jar[cookieSess]
	do("POST", "/logout", url.Values{})
	r := httptest.NewRequest("GET", "/watch?cat=1&v=4", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Authorization", "Bearer "+m)
	tw := httptest.NewRecorder()
	h.ServeHTTP(tw, r)
	if tw.Code != 200 {
		t.Errorf("토큰 = Operator skb : %d", tw.Code)
	}
	if w := do("POST", "/login", url.Values{"step": {"pw"}, "id": {"noc"}, "pw": {gpw}}); w.Code != 303 || w.Header().Get("Location") != "./" || jar[cookieSess] == "" || jar[cookiePre] != "" || sessAge(w) != 0 {
		t.Errorf("그룹 = 비밀번호만으로 로그인 : %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := do("GET", "/", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "<small>Viewer</small>") {
		t.Errorf("그룹 로그인 뒤 : %d", w.Code)
	}
	do("POST", "/logout", url.Values{})
	jar[cookieSess] = old
	if w := do("GET", "/users", nil); w.Code != 303 {
		t.Errorf("로그아웃한 옛 쿠키 : %d", w.Code)
	}
	delete(jar, cookieSess)
	for range failMax {
		do("POST", "/login", url.Values{"step": {"pw"}, "id": {"adm"}, "pw": {"wrong"}})
	}
	if w := do("POST", "/login", url.Values{"step": {"pw"}, "id": {"adm"}, "pw": {"new-password-1"}}); !strings.Contains(w.Body.String(), "잠겼습니다") {
		t.Error("5 번 틀리면 잠금")
	}
}

// 틀 : 계정 / 로그인 / 비밀번호 화면이 값으로 그려지는지 (DB 없이 값만 넣어)
func TestAuthTemplates(t *testing.T) {
	me := &Who{ID: "adm", Name: "관리자", Role: roleAdmin}
	base := func(m map[string]any) map[string]any {
		m["Me"], m["AuthOn"], m["Admin"], m["ScopeWorld"], m["Title"] = me, true, true, true, "t"
		return m
	}
	var b strings.Builder
	rows := []acctRow{{ID: "adm", Role: "admin", Self: true, OTP: true, Created: "2026-12-01"},
		{ID: "skb-web", Role: "operator", Group: "skb", Token: true, Kind: kindToken, KindText: "토큰", Locked: "13:00"}, {ID: "v", Role: "viewer", Disabled: true},
		{ID: "noc", Role: "viewer", Kind: kindGroup, KindText: "그룹"}}
	if err := webTmpl.ExecuteTemplate(&b, "users", base(map[string]any{"Rows": rows, "Groups": []ViewDef{{Key: "skb", Name: "SKB"}}, "Secret": "hwt_x", "Active": "users"})); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`<p class="secret">hwt_x</p>`, `>토큰 다시 만들기</button>`, `<option value="skb" selected>skb</option>`, `value="unlock"`, `value="enable"`,
		`<small>(나)</small>`, `<td>그룹</td>`, `>비밀번호 다시 만들기</button>`, `<option value="group">그룹 (비밀번호)</option>`, `class="btn danger">지우기`, `href="/users"`, `<span>관리자</span><small>Admin</small>`} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("계정 화면 : %q 없음", s)
		}
	}
	if strings.Count(b.String(), `value="delete"`) != 3 {
		t.Error("자기 계정은 지우기 단추 없음")
	}
	b.Reset()
	if err := webTmpl.ExecuteTemplate(&b, "login", base(map[string]any{"Step": "otpset", "ID": "adm", "QR": qrSVG("x"), "Secret": "ABCD EFGH", "Active": "login", "Me": &Who{Role: roleGuest}})); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !strings.Contains(s, `<svg class="qr"`) || !strings.Contains(s, "ABCD EFGH") || !strings.Contains(s, `name="code"`) || strings.Contains(s, `href="/login"`) {
		t.Error("OTP 등록 화면")
	}
	// 로그인 화면 = 메뉴 / 머리 없이 로그인만 + 경고 문구 + 로그인 상태 유지, OTP = 6 칸 + 인증하기 (12-02)
	if s := b.String(); strings.Count(s, `<input name="c"`) != 6 || !strings.Contains(s, ">인증하기</button>") || strings.Contains(s, `class="side"`) {
		t.Error("OTP 화면 : 6 칸 / 인증하기 / 메뉴 없음")
	}
	b.Reset()
	if err := webTmpl.ExecuteTemplate(&b, "login", base(map[string]any{"ID": "adm", "Long": true, "Notice": []string{"줄 1", "줄 2"}, "Active": "login", "Me": &Who{Role: roleGuest}})); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`name="long" value="1" checked`, "<p>줄 1</p><p>줄 2</p>", `value="adm"`} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("로그인 화면 : %q 없음", w)
		}
	}
	if s := b.String(); strings.Contains(s, `class="side"`) || strings.Contains(s, `class="top"`) {
		t.Error("로그인 화면에 메뉴 / 머리")
	}
	b.Reset()
	if err := webTmpl.ExecuteTemplate(&b, "password", base(map[string]any{"Reset": true, "Err": "e"})); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Contains(s, `name="old"`) || !strings.Contains(s, "임시 비밀번호입니다") {
		t.Error("임시 비밀번호 화면 = 지금 비밀번호 칸 없음")
	}
}

// TestEmptyPreCookie : 앞단 nginx 가 쿠키 없이도 "hw_p=" (빈 값) 을 넘김 -> 로그인 화면에 "시간이 지났습니다" 가 나오면 안 됨
func TestEmptyPreCookie(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	authOn(d)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/login", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Cookie", "hw_s=; hw_p=")
	d.apiHandler().ServeHTTP(w, r)
	if body := w.Body.String(); w.Code != 200 || strings.Contains(body, "시간이 지났습니다") {
		t.Fatalf("빈 hw_p : %d %v", w.Code, strings.Contains(body, "시간이 지났습니다"))
	}
}
