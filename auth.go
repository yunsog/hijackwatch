// SPDX-License-Identifier: Apache-2.0

package main

// auth.go : 로그인 (12-01 사용자). 역할 = Guest (로그인 없음) / Viewer / Operator / Admin, Operator 는 그룹 ([auth] group.<키>).
//
// 누구인지 (who) 는 요청마다 이 순서 :
//   1. 로그인 쿠키 hw_s (ID / 비밀번호 + OTP 로 받음, HMAC 서명) 가 맞으면 그 계정
//   2. 아니고 Authorization: Bearer <토큰> 이 토큰 계정의 것이면 그 계정 (스크립트 / 앞단용, 비밀번호 / OTP 없음)
//   3. 둘 다 아니면 Guest = [auth] guest 의 구분만 (guest 가 없으면 로그인 화면으로)
// 계정 = DB account 표 (authdb.go), 60 초마다 메모리로 읽어 둠 (DB 가 끊겨도 직전 것으로 계속).
// [auth] enable 이 꺼져 있으면 로그인 없음 = 누구나 Admin (전과 같음, [http] allow 주소 문만).
// hijackwatch 는 앞에 무엇 (프록시) 이 있는지 모름. 토큰은 HTTP 표준 헤더라 누가 내든 같게 다룸.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Role : 역할 (큰 값이 더 많이 함)
type Role int

const (
	roleGuest    Role = iota // 로그인 없음 = [auth] guest 의 구분만, 보기만
	roleViewer               // 전체 보기만
	roleOperator             // 자기 그룹의 구분만 보고, 그 구분만 바꿈
	roleAdmin                // 전체 + 설정 / 계정 관리
)

// roleNames : 설정 / DB / 화면의 이름 (번호 = Role)
var roleNames = []string{"guest", "viewer", "operator", "admin"}

func (r Role) String() string { return roleNames[r] }

// Label : 화면 글 (Guest / Viewer / Operator / Admin)
func (r Role) Label() string { return strings.ToUpper(roleNames[r][:1]) + roleNames[r][1:] }

// parseRole : 계정의 역할 이름 (guest 는 계정이 아님)
func parseRole(s string) (Role, bool) {
	i := slices.Index(roleNames, s)
	return Role(i), i > 0
}

const (
	cookieSess = "hw_s"            // 로그인 쿠키
	cookiePre  = "hw_p"            // 로그인 중 (비밀번호는 맞고 OTP 전) 쿠키
	preLife    = 5 * time.Minute   // 로그인 중 쿠키의 수명
	tokenPfx   = "hwt_"            // 토큰 앞 글자 (로그 / 설정에서 알아보기)
	whoCtxKey  = authCtxKey("who") // 요청 context 에 넣은 Who
)

type authCtxKey string

// Who : 요청한 사람
type Who struct {
	ID      string   // 계정 (Guest = "")
	Name    string   // 이름 (없으면 ID)
	Role    Role     // 역할
	Group   string   // Operator 의 그룹 키
	Scope   *ViewDef // 볼 수 있는 구분 (nil = 전체). Guest = [auth] guest, Operator = 그룹
	Token   bool     // 토큰으로 들어옴 (비밀번호 바꾸기 / 로그아웃 없음)
	Open    bool     // 로그인을 쓰지 않음 ([auth] enable = false) = 누구나 Admin
	PwReset bool     // 임시 비밀번호 = 새 비밀번호부터
}

// canWrite : 바꾸기 (예외 등록 / 삭제, AS 메일, 실제 하이제킹 이력) 를 할 수 있는지
func (w *Who) canWrite() bool { return w.Role >= roleOperator }

// catOK : 이 구분을 볼 / 바꿀 수 있는지 (world = 국제)
func (w *Who) catOK(cat int, world bool) bool {
	switch {
	case w.Scope == nil:
		return true
	case world:
		return w.Scope.World
	}
	return slices.Contains(w.Scope.Cats, cat)
}

// who : 요청한 사람 (authOnly 가 context 에 넣은 것, 없으면 새로 셈 = 시험 / 다른 길)
func (d *daemon) who(r *http.Request) *Who {
	if w, ok := r.Context().Value(whoCtxKey).(*Who); ok {
		return w
	}
	return d.whoOf(r)
}

// whoOf : 쿠키 > Bearer 토큰 > Guest
func (d *daemon) whoOf(r *http.Request) *Who {
	if !d.cfg.AuthOn {
		return &Who{Role: roleAdmin, Open: true}
	}
	set := d.accts.Load()
	if c, err := r.Cookie(cookieSess); err == nil && set != nil {
		if a := d.checkSession(set, c.Value, time.Now()); a != nil {
			return d.whoAcct(a, false)
		}
	}
	if tok := bearer(r); tok != "" && set != nil {
		if a := set.byToken[hashToken(tok)]; a != nil && a.Kind == kindToken && !a.Disabled {
			return d.whoAcct(a, true)
		}
	}
	return &Who{Role: roleGuest, Scope: d.cfg.Guest}
}

// whoAcct : 계정 -> Who. 그룹이 설정에 없는 Operator 는 Guest 범위 (설정에서 그룹을 지운 경우). Viewer 의 그룹은 고르기 (없으면 전체)
func (d *daemon) whoAcct(a *account, token bool) *Who {
	w := &Who{ID: a.ID, Name: cmpOr(a.Name, a.ID), Role: a.Role, Group: a.Group, Token: token, PwReset: a.PwReset && !token}
	switch {
	case a.Role == roleOperator:
		if w.Scope = d.cfg.group(a.Group); w.Scope == nil {
			w.Role, w.Scope = roleGuest, d.cfg.Guest
		}
	case a.Role == roleViewer && a.Group != "": // Viewer 는 그룹이 있으면 그 구분만 (12-03), 없거나 설정에서 지운 그룹이면 전체
		w.Scope = d.cfg.group(a.Group)
	}
	return w
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// bearer : Authorization: Bearer <토큰> 의 토큰 (없으면 "")
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

// hashToken : DB / 메모리에는 토큰의 SHA-256 (hex) 만
func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// newToken : 토큰 하나 (32 바이트 무작위)
func newToken() string { return tokenPfx + randText(32) }

// randText : n 바이트 무작위 -> base64url 글자
func randText(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- 쿠키 : "글|...|만료" + "." + HMAC-SHA256 (키 = state/session.key) ---

// sign : 글 -> 쿠키 값
func (d *daemon) sign(payload string) string {
	m := hmac.New(sha256.New, d.sessKey)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// unsign : 쿠키 값 -> 글 (서명이 틀리면 "", false)
func (d *daemon) unsign(v string) (string, bool) {
	p, s, ok := strings.Cut(v, ".")
	if !ok || len(d.sessKey) == 0 {
		return "", false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sum, err2 := base64.RawURLEncoding.DecodeString(s)
	if err1 != nil || err2 != nil {
		return "", false
	}
	m := hmac.New(sha256.New, d.sessKey)
	m.Write(payload)
	if !hmac.Equal(sum, m.Sum(nil)) {
		return "", false
	}
	return string(payload), true
}

// sessionValue : 로그인 쿠키 값 = s|계정|세대|만료|유지 (유지 1 = "로그인 상태 유지" = 브라우저를 닫아도 남는 쿠키, 12-02)
func (d *daemon) sessionValue(a *account, long bool, now time.Time) string {
	return d.sign(fmt.Sprintf("s|%s|%d|%d|%s", a.ID, a.Gen, now.Add(d.cfg.Session).Unix(), flag01(long)))
}

// setSession : 로그인 쿠키 쓰기. 유지 = 만료까지 남는 쿠키, 아니면 브라우저를 닫으면 지워지는 쿠키 (서버 쪽 만료는 둘 다 [auth] session)
func (d *daemon) setSession(w http.ResponseWriter, a *account, long bool, now time.Time) {
	life := time.Duration(0) // 0 = Max-Age 없음 = 브라우저 세션 쿠키
	if long {
		life = d.cfg.Session
	}
	d.setCookie(w, cookieSess, d.sessionValue(a, long, now), life)
}

// sessionLong : 로그인 쿠키가 "로그인 상태 유지" 인지 (비밀번호를 바꿔 쿠키를 새로 줄 때 그대로 두려고)
func (d *daemon) sessionLong(r *http.Request) bool {
	c, err := r.Cookie(cookieSess)
	if err != nil {
		return false
	}
	p, ok := d.unsign(c.Value)
	f := strings.Split(p, "|")
	return ok && len(f) == 5 && f[4] == "1"
}

func flag01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// checkSession : 로그인 쿠키 -> 계정 (서명 / 만료 / 세대 (로그아웃, 비밀번호 바꿈 = +1) / 사용 중지 확인)
func (d *daemon) checkSession(set *accountSet, v string, now time.Time) *account {
	p, ok := d.unsign(v)
	f := strings.Split(p, "|")
	if !ok || (len(f) != 4 && len(f) != 5) || f[0] != "s" { // 4 = 12-02 전 쿠키 (유지 칸 없음)
		return nil
	}
	gen, err1 := strconv.ParseUint(f[2], 10, 32)
	exp, err2 := strconv.ParseInt(f[3], 10, 64)
	a := set.byID[f[1]]
	if err1 != nil || err2 != nil || a == nil || !a.pwLogin() || a.Disabled || uint32(gen) != a.Gen || now.Unix() > exp {
		return nil
	}
	return a
}

// preValue / parsePre : 로그인 중 쿠키 = p|계정|세대|단계|유지|만료 (단계 otp = 코드 넣기, otpset = OTP 등록,
// 유지 = 비밀번호 화면의 "로그인 상태 유지" 를 OTP 다음까지 들고 감).
// 계정은 부르는 쪽이 DB 에서 바로 읽어 세대 / 상태를 봄 (막 만든 계정은 메모리 표에 아직 없을 수 있음)
func (d *daemon) preValue(a *account, stage string, long bool, now time.Time) string {
	return d.sign(fmt.Sprintf("p|%s|%d|%s|%s|%d", a.ID, a.Gen, stage, flag01(long), now.Add(preLife).Unix()))
}

type preInfo struct {
	ID    string
	Gen   uint32
	Stage string
	Long  bool
}

func (d *daemon) parsePre(v string, now time.Time) (preInfo, bool) {
	p, ok := d.unsign(v)
	f := strings.Split(p, "|")
	if !ok || len(f) != 6 || f[0] != "p" || (f[3] != "otp" && f[3] != "otpset") {
		return preInfo{}, false
	}
	g, err1 := strconv.ParseUint(f[2], 10, 32)
	exp, err2 := strconv.ParseInt(f[5], 10, 64)
	if err1 != nil || err2 != nil || now.Unix() > exp {
		return preInfo{}, false
	}
	return preInfo{ID: f[1], Gen: uint32(g), Stage: f[3], Long: f[4] == "1"}, true
}

// setCookie : 쿠키 쓰기 (value "" = 지움). Path / = 앞단이 주소 앞에 무엇을 붙여도 (/hijack/ ..) 같은 쿠키
func (d *daemon) setCookie(w http.ResponseWriter, name, value string, life time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: d.cfg.CookieSecure, SameSite: http.SameSiteLaxMode}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(life.Seconds())
	}
	http.SetCookie(w, c)
}

// loadSessionKey : state/session.key (없으면 만듦, 0600). 판 올리기 / 다시 시작해도 같은 키 = 로그인 유지
func loadSessionKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil && len(b) >= 32 {
		return b, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, 32)
	rand.Read(b)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	log.Printf("login : new cookie key %s", path)
	return b, nil
}

// --- 길마다 허용 ---

// authStatic : 누구나 (로그인 화면 / 그림 / 사전)
var authStatic = map[string]bool{"/login": true, "/logout": true, "/alarm.mp3": true, "/logo.svg": true, "/favicon.svg": true, "/favicon.ico": true}

// authOnly : 요청마다 who 를 셈해 context 에 넣고, 역할 / 구분으로 길을 막음.
// 로그인 안 됨 (Guest) 이 볼 수 없는 화면 = 로그인 화면으로 (API 는 403)
func (d *daemon) authOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		me := d.whoOf(r)
		r = r.WithContext(context.WithValue(r.Context(), whoCtxKey, me))
		w.Header().Set("X-Frame-Options", "DENY") // 다른 사이트가 이 화면을 iframe 에 넣어 누르게 속이는 것 (clickjacking) 을 막음
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !d.sameOrigin(r) { // 모든 바꾸기 요청 : 다른 사이트에서 보낸 것은 막음 (CSRF)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request"})
			return
		}
		if r.Method == http.MethodPost { // 구분 검사 (scopePost) 가 양식을 먼저 읽음 = 크기 상한을 여기서 (화면들의 가장 큰 값)
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		code, msg := d.allowed(me, r)
		switch {
		case code == 0:
			h.ServeHTTP(w, r)
		case code == http.StatusSeeOther: // 상대 주소 (앞단이 주소 앞에 무엇을 붙여도 맞게)
			w.Header().Set("Location", msg)
			w.WriteHeader(code)
		case strings.HasPrefix(r.URL.Path, "/api/"): // API 는 한국어 그대로 (전과 같음)
			writeJSON(w, code, map[string]string{"error": tr("ko", msg)})
		default:
			http.Error(w, tr(d.lang(r), msg), code)
		}
	})
}

// allowed : 0 = 됨, 303 = 그 주소로 (msg), 그 밖 = 막음 (msg = 까닭의 사전 키, i18n.go)
func (d *daemon) allowed(me *Who, r *http.Request) (int, string) {
	p := r.URL.Path
	if authStatic[p] || me.Open {
		return 0, ""
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	if me.Role == roleGuest {
		if me.Scope == nil || !scopeOK(me, r) {
			if get && !strings.HasPrefix(p, "/api/") {
				return http.StatusSeeOther, "login"
			}
			return http.StatusForbidden, "a_login"
		}
		return 0, ""
	}
	if me.PwReset && p != "/password" {
		return http.StatusSeeOther, "password"
	}
	switch {
	case p == "/users" || p == "/settings":
		if me.Role < roleAdmin {
			return http.StatusForbidden, "a_admin"
		}
		return 0, ""
	case p == "/password":
		if me.Token {
			return http.StatusForbidden, "a_token_pw"
		}
		return 0, ""
	case strings.HasPrefix(p, "/api/"):
		if me.Scope != nil {
			return http.StatusForbidden, "a_api"
		}
		return 0, ""
	}
	if !get && !me.canWrite() {
		return http.StatusForbidden, "no_write_e"
	}
	if me.Scope != nil && !scopeOK(me, r) {
		return http.StatusForbidden, "a_scope"
	}
	return 0, ""
}

// scopeOK : 구분이 정해진 사람 (Guest, Operator) 이 볼 / 바꿀 수 있는 요청.
// 보기 = 그 구분 / 국제 화면과 거기서 가는 상세. Guest 는 보기만 (분석 / 이력 일부 없음), Operator 는 그 구분의 바꾸기도
func scopeOK(me *Who, r *http.Request) bool {
	g := me.Scope
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	if !get {
		if me.Role < roleOperator {
			return false
		}
		if err := r.ParseForm(); err != nil {
			return false
		}
		return scopePost(me, r)
	}
	q := r.URL.Query()
	catIn := func() bool { return slices.Contains(g.Cats, catParam(q)) }
	switch r.URL.Path {
	case "/":
		return true
	case "/watch", "/prefix":
		return catIn()
	case "/suspects", "/check": // 국제 화면, 국제 줄의 상세 (경로 조회)
		return g.World
	case "/invalid", "/aspa": // 분석 = Operator 만 (국제가 있는 그룹)
		return g.World && me.Role >= roleViewer
	case "/timeline": // 발생 추이 = 줄이 그 구분 / 국제뿐 (webtime.go webTimeline 이 viewOf 로 거름)
		return true
	case "/history": // 국제 = 종료된 하이제킹 (k=world, cat=world), 구분은 그 구분의 것만
		return (g.World && (q.Get("k") == "world" || q.Get("cat") == "world")) || catIn()
	}
	return false
}

// scopePost : Operator 의 바꾸기 = 그 구분만. /prefix 의 cat (그리고 예외 지우기의 wcat), /history 의 cat (world = 국제)
func scopePost(me *Who, r *http.Request) bool {
	f := r.Form
	switch r.URL.Path {
	case "/prefix":
		if w := f.Get("wcat"); w != "" {
			n, err := strconv.Atoi(w)
			if err != nil || !me.catOK(n, false) {
				return false
			}
		}
		return me.catOK(catParam(f), false)
	case "/history":
		if f.Get("cat") == "world" {
			return me.catOK(0, true)
		}
		n, err := strconv.Atoi(f.Get("cat"))
		return err == nil && me.catOK(n, false)
	}
	return false
}

// actor : 기록의 "누가" = 계정 (있으면) + 주소
func (d *daemon) actor(r *http.Request) string {
	if me := d.who(r); me.ID != "" {
		return me.ID + " " + d.clientAddr(r)
	}
	return d.clientAddr(r)
}
