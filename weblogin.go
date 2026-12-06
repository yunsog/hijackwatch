// SPDX-License-Identifier: Apache-2.0

package main

// weblogin.go : 로그인 화면 (12-01 사용자, [auth] enable).
//
//   GET  /login               단계에 맞는 양식 (ID / 비밀번호 -> OTP 코드, 처음이면 OTP 등록 QR)
//   POST /login  step = pw    비밀번호 확인 -> 로그인 중 쿠키 hw_p (5 분, 단계 otp / otpset, long = 로그인 상태 유지)
//                step = otp   코드 (code, 없으면 6 칸 c 를 이음) 확인 -> 로그인 쿠키 hw_s ([auth] session), 임시 비밀번호면 /password 로
//                             로그인 상태 유지 = 만료까지 남는 쿠키, 아니면 브라우저를 닫으면 지워지는 쿠키 (12-02, nms 와 같음)
//                step = cancel 처음으로 (다른 계정으로 로그인)
// 화면 = 메뉴 / 머리 없이 로그인 상자만 + 아래 경고 문구 ([auth] notice.<n>), OTP 6 칸이 다 차면 바로 보냄 (12-02)
//   POST /logout              그 계정의 세대 +1 (모든 곳의 로그인이 풀림) + 쿠키 지움
//   GET / POST /password      비밀번호 바꾸기 (임시 비밀번호면 지금 비밀번호 없이)
// 계정 / 단계는 DB 에서 바로 읽음 (막 만든 계정 / 바뀐 잠금도 바로). 틀린 이유는 하나로 ("ID 또는 비밀번호가 틀림").
// 잠금 : 계정 = 비밀번호 / 코드 5 번 틀리면 15 분, 주소 = 10 분에 20 번 틀리면 10 분.
// 돌려보내기는 상대 주소 (앞단이 주소 앞에 무엇을 붙여도 맞게).

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	ipFailMax    = 20               // 주소마다 이만큼 틀리면
	ipFailWindow = 10 * time.Minute // 이 동안 막음
)

// ipFails : 주소마다 로그인 실패 (메모리, 판 올리기 / 다시 시작하면 비움)
type ipFails struct {
	mu sync.Mutex
	m  map[string]*ipFail
}

type ipFail struct {
	n     int
	since time.Time
}

// blocked : 이 주소가 막혔는지
func (f *ipFails) blocked(addr string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.m[addr]
	return x != nil && x.n >= ipFailMax && now.Sub(x.since) < ipFailWindow
}

// add : 실패 하나 (창이 지났으면 새로 셈). 표가 크면 오래된 것을 버림
func (f *ipFails) add(addr string, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]*ipFail{}
	}
	if len(f.m) > 10000 {
		for k, x := range f.m {
			if now.Sub(x.since) >= ipFailWindow {
				delete(f.m, k)
			}
		}
	}
	x := f.m[addr]
	if x == nil || now.Sub(x.since) >= ipFailWindow {
		x = &ipFail{since: now}
		f.m[addr] = x
	}
	x.n++
}

// dummyHash : 없는 계정에도 같은 시간만큼 셈 (있는 ID 인지 시간으로 알 수 없게)
var dummyHash = sync.OnceValue(func() string { h, _ := hashPassword(randText(16)); return h })

// webLogin : GET / POST /login
func (d *daemon) webLogin(w http.ResponseWriter, r *http.Request) {
	if !d.cfg.AuthOn {
		seeOther(w, "./")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now()
	data := map[string]any{"Title": tr(d.lang(r), "login"), "Notice": d.cfg.noticeLines()}
	if r.Method == http.MethodPost {
		if !d.sameOrigin(r) {
			http.Error(w, tr(d.lang(r), "cross_site"), http.StatusForbidden)
			return
		}
		switch r.Form.Get("step") {
		case "pw":
			if d.loginPassword(w, r, data, now) {
				return
			}
		case "otp":
			if d.loginOTP(w, r, data, now) {
				return
			}
		default: // cancel
			d.setCookie(w, cookiePre, "", 0)
			seeOther(w, "login")
			return
		}
	} else if me := d.who(r); me.ID != "" && !me.Token {
		seeOther(w, "./") // 이미 로그인
		return
	} else if c, err := r.Cookie(cookiePre); err == nil && c.Value != "" { // 앞단 nginx 는 쿠키가 없어도 "hw_p=" (빈 값) 을 넘김
		d.preStage(r, c.Value, data, now)
	}
	d.render(w, r, "login", "login", data)
}

// loginPassword : ID / 비밀번호 확인. true = 돌려보냄 (다음 단계)
func (d *daemon) loginPassword(w http.ResponseWriter, r *http.Request, data map[string]any, now time.Time) bool {
	addr := d.clientAddr(r)
	id := strings.ToLower(strings.TrimSpace(r.Form.Get("id")))
	pw := r.Form.Get("pw")
	long := r.Form.Get("long") != "" // "로그인 상태 유지" (12-02)
	data["ID"], data["Long"] = id, long
	if d.loginFail.blocked(addr, now) {
		data["Err"] = tr(d.lang(r), "lg_blocked")
		return false
	}
	db := d.acctDB()
	if db == nil {
		data["Err"] = tr(d.lang(r), "lg_nodb")
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	a, err := getAccount(ctx, db, id)
	if err != nil {
		data["Err"] = "DB : " + err.Error()
		return false
	}
	if a == nil || !a.pwLogin() || a.Disabled {
		checkPassword(dummyHash(), pw)
		d.loginFail.add(addr, now)
		logf("login failed : %q missing / token account / disabled (%s)", id, addr)
		data["Err"] = tr(d.lang(r), "lg_wrong")
		return false
	}
	if a.Locked.After(now) {
		data["Err"] = fmt.Sprintf(tr(d.lang(r), "lg_locked"), a.Locked.Local().Format("15:04"))
		return false
	}
	if !checkPassword(a.PwHash, pw) {
		d.loginFail.add(addr, now)
		d.accountFail(ctx, db, a)
		logf("login failed : %s password (%s)", id, addr)
		data["Err"] = tr(d.lang(r), "lg_wrong")
		return false
	}
	if a.Kind == kindGroup { // 그룹 = 비밀번호만 = 여기서 로그인
		if err := updateAccount(ctx, db, a.ID, "fail = 0, locked_until = NULL, last_login = UTC_TIMESTAMP()"); err != nil {
			data["Err"] = "DB : " + err.Error()
			return false
		}
		d.loggedIn(w, a, long, addr, now)
		return true
	}
	stage := "otp"
	if !a.OTPOn { // 처음 (또는 Admin 이 OTP 초기화) = 새 비밀 키로 등록부터
		stage = "otpset"
		if err := updateAccount(ctx, db, a.ID, "otp_secret = ?, otp_last = 0", newOTPSecret()); err != nil {
			data["Err"] = "DB : " + err.Error()
			return false
		}
	}
	d.setCookie(w, cookiePre, d.preValue(a, stage, long, now), preLife)
	seeOther(w, "login")
	return true
}

// loginOTP : 코드 확인 -> 로그인. true = 돌려보냄
func (d *daemon) loginOTP(w http.ResponseWriter, r *http.Request, data map[string]any, now time.Time) bool {
	addr := d.clientAddr(r)
	c, err := r.Cookie(cookiePre)
	if err != nil || c.Value == "" {
		seeOther(w, "login")
		return true
	}
	a, pre := d.preStage(r, c.Value, data, now)
	if a == nil {
		return false // preStage 가 까닭을 넣음
	}
	if d.loginFail.blocked(addr, now) {
		data["Err"] = tr(d.lang(r), "lg_blocked")
		return false
	}
	db := d.acctDB()
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	code := r.Form.Get("code") // 화면 스크립트가 6 칸을 모아 넣음
	if code == "" {
		code = strings.Join(r.Form["c"], "") // 스크립트가 없으면 6 칸 (c) 을 그대로
	}
	step := totpCheck(a.OTPSecret, code, now, a.OTPLast)
	if step == 0 {
		d.loginFail.add(addr, now)
		d.accountFail(ctx, db, a)
		logf("login failed : %s OTP (%s)", a.ID, addr)
		data["Err"] = tr(d.lang(r), "lg_badcode")
		return false
	}
	if err := updateAccount(ctx, db, a.ID, "otp_on = 1, otp_last = ?, fail = 0, locked_until = NULL, last_login = UTC_TIMESTAMP()", step); err != nil {
		data["Err"] = "DB : " + err.Error()
		return false
	}
	if pre.Stage == "otpset" {
		logf("login : %s OTP registered (%s)", a.ID, addr)
	}
	d.loggedIn(w, a, pre.Long, addr, now)
	return true
}

// loggedIn : 로그인 끝 = 로그인 쿠키 (long = 로그인 상태 유지) + 돌려보냄 (임시 비밀번호면 비밀번호 바꾸기로)
func (d *daemon) loggedIn(w http.ResponseWriter, a *account, long bool, addr string, now time.Time) {
	d.reloadAccounts() // 로그인 쿠키 검사는 메모리 표 = 막 만든 계정도 바로 들어가게
	d.setCookie(w, cookiePre, "", 0)
	d.setSession(w, a, long, now)
	logf("login : %s %s (%s)", a.ID, accountRoleText(a), addr)
	if a.PwReset {
		seeOther(w, "password")
	} else {
		seeOther(w, "./")
	}
}

// preStage : 로그인 중 쿠키 -> 계정 / 단계 (DB 에서 바로) + 화면 값 (단계, OTP 등록 QR). 안 맞으면 nil (처음 양식)
func (d *daemon) preStage(r *http.Request, v string, data map[string]any, now time.Time) (*account, preInfo) {
	pre, ok := d.parsePre(v, now)
	if !ok {
		data["Err"] = tr(d.lang(r), "lg_timeout")
		return nil, pre
	}
	db := d.acctDB()
	if db == nil {
		data["Err"] = tr(d.lang(r), "lg_nodb")
		return nil, pre
	}
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	a, err := getAccount(ctx, db, pre.ID)
	switch {
	case err != nil:
		data["Err"] = "DB : " + err.Error()
		return nil, pre
	case a == nil || a.Kind != kindPerson || a.Disabled || a.Gen != pre.Gen:
		data["Err"] = tr(d.lang(r), "lg_changed")
		return nil, pre
	case a.Locked.After(now):
		data["Err"] = fmt.Sprintf(tr(d.lang(r), "lg_locked"), a.Locked.Local().Format("15:04"))
		return nil, pre
	}
	data["Step"], data["ID"] = pre.Stage, a.ID
	if pre.Stage == "otpset" {
		u := otpURL("hijackwatch", a.ID, a.OTPSecret)
		data["QR"], data["Secret"] = qrSVG(u), spaced(a.OTPSecret)
	}
	return a, pre
}

// accountFail : 틀림 하나 (5 번째면 15 분 잠그고 다시 셈)
func (d *daemon) accountFail(ctx context.Context, db *sql.DB, a *account) {
	if a.Fail+1 >= failMax {
		updateAccount(ctx, db, a.ID, "fail = 0, locked_until = UTC_TIMESTAMP() + INTERVAL ? SECOND", int(failLock.Seconds()))
		logf("login : %s locked %s (%d failures)", a.ID, failLock, failMax)
		return
	}
	updateAccount(ctx, db, a.ID, "fail = fail + 1")
}

// spaced : 비밀 키를 4 글자씩 띄움 (앱에 손으로 넣을 때)
func spaced(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// seeOther : 303 + 상대 주소
func seeOther(w http.ResponseWriter, loc string) {
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusSeeOther)
}

// webLogout : POST /logout = 세대 +1 (그 계정의 모든 로그인이 풀림) + 쿠키 지움
func (d *daemon) webLogout(w http.ResponseWriter, r *http.Request) {
	if !d.sameOrigin(r) {
		http.Error(w, tr(d.lang(r), "cross_site"), http.StatusForbidden)
		return
	}
	if me := d.who(r); me.ID != "" && !me.Token {
		if db := d.acctDB(); db != nil {
			ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
			defer cancel()
			if err := updateAccount(ctx, db, me.ID, "gen = gen + 1"); err == nil {
				d.reloadAccounts()
			}
		}
		logf("logout : %s (%s)", me.ID, d.clientAddr(r))
	}
	d.setCookie(w, cookieSess, "", 0)
	d.setCookie(w, cookiePre, "", 0)
	seeOther(w, "login")
}

// webPassword : GET / POST /password (로그인한 사람 계정만, authOnly 가 확인)
func (d *daemon) webPassword(w http.ResponseWriter, r *http.Request) {
	me := d.who(r)
	data := map[string]any{"Title": tr(d.lang(r), "pw_change"), "Reset": me.PwReset}
	if me.ID == "" || me.Token {
		http.Error(w, tr(d.lang(r), "pw_only_person"), http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
			return
		}
		if !d.sameOrigin(r) {
			http.Error(w, tr(d.lang(r), "cross_site"), http.StatusForbidden)
			return
		}
		if msg := d.changePassword(w, r, me); msg != "" {
			data["Err"] = msg
		} else {
			seeOther(w, "./")
			return
		}
	}
	d.render(w, r, "password", "pw", data)
}

// changePassword : 바꾸기 ("" = 됨, 아니면 까닭). 세대 +1 = 다른 곳의 로그인은 풀림, 이 브라우저는 새 쿠키
func (d *daemon) changePassword(w http.ResponseWriter, r *http.Request, me *Who) string {
	db := d.acctDB()
	if db == nil {
		return tr(d.lang(r), "pw_nodb")
	}
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	a, err := getAccount(ctx, db, me.ID)
	if err != nil || a == nil {
		return tr(d.lang(r), "pw_noread")
	}
	if !a.PwReset && !checkPassword(a.PwHash, r.Form.Get("old")) {
		return tr(d.lang(r), "pw_wrong_now")
	}
	pw := r.Form.Get("new")
	if pw != r.Form.Get("new2") {
		return tr(d.lang(r), "pw_mismatch")
	}
	if err := checkNewPassword(pw, a.ID); err != nil {
		return err.Error()
	}
	if checkPassword(a.PwHash, pw) {
		return tr(d.lang(r), "pw_same")
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err.Error()
	}
	if err := updateAccount(ctx, db, a.ID, "pw_hash = ?, pw_reset = 0, gen = gen + 1", h); err != nil {
		return "DB : " + err.Error()
	}
	a.Gen++
	d.reloadAccounts()
	d.setSession(w, a, d.sessionLong(r), time.Now()) // 로그인 상태 유지는 그대로
	logf("password changed : %s (%s)", a.ID, d.clientAddr(r))
	return ""
}
