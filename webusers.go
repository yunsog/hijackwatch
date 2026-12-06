// SPDX-License-Identifier: Apache-2.0

package main

// webusers.go : 계정 관리 화면 (Admin 만, authOnly).
//
//   GET  /users                    계정 목록 + 새 계정 양식
//   POST /users  action = add      새 계정 (사람 = 임시 비밀번호, 토큰 = 새 토큰 : 이 응답에서 한 번만 보임)
//                       role       역할 / 그룹 바꾸기
//                       reset_pw   임시 비밀번호 (한 번 보임, 다음 로그인 때 바꿈)
//                       reset_otp  OTP 다시 등록 (다음 로그인 때 QR)
//                       token      토큰 다시 만들기 (옛 토큰은 바로 안 됨, 한 번 보임)
//                       disable / enable / unlock / delete
// 자기 계정의 역할 바꾸기 / 사용 중지 / 지우기는 안 됨, 마지막 Admin (사용 중인 사람 계정) 도 못 내리거나 멈추거나 지움.
// 로그인에 영향 있는 바꾸기 (역할, 비밀번호, OTP, 사용 중지) 는 세대 +1 = 그 계정의 로그인이 풀림.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// acctRow : 계정 표 한 줄
type acctRow struct {
	ID, Name, Kind, KindText   string
	Role, Group                string
	OTP, Disabled, Self, Token bool
	Locked, Last, Created      string
}

// webUsers : GET / POST /users
func (d *daemon) webUsers(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form : "+err.Error(), http.StatusBadRequest)
		return
	}
	lang := d.lang(r)
	data := map[string]any{"Title": tr(lang, "nav_users")}
	if r.Method == http.MethodPost {
		if !d.sameOrigin(r) {
			http.Error(w, tr(lang, "cross_site"), http.StatusForbidden)
			return
		}
		msg, secret := d.doUsers(r, lang)
		if secret == "" { // 새로 고침해도 다시 보내지 않게 (PRG)
			seeOther(w, "users?msg="+url.QueryEscape(msg))
			return
		}
		data["Msg"], data["Secret"] = msg, secret // 비밀번호 / 토큰은 이 응답에서만
	} else if m := r.Form.Get("msg"); m != "" {
		data["Msg"] = m
	}
	d.renderUsers(w, r, data)
}

// renderUsers : 목록 (DB 에서 바로)
func (d *daemon) renderUsers(w http.ResponseWriter, r *http.Request, data map[string]any) {
	data["Groups"], data["AuthOn"] = d.cfg.Groups, d.cfg.AuthOn
	db, lang := d.acctDB(), d.lang(r)
	if db == nil {
		data["Err"] = tr(lang, "u_nodb_view")
		d.render(w, r, "users", "users", data)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	list, err := loadAccounts(ctx, db)
	if err != nil {
		data["Err"] = "DB : " + err.Error()
	}
	me, now := d.who(r), time.Now()
	rows := make([]acctRow, 0, len(list))
	for _, a := range list {
		x := acctRow{ID: a.ID, Name: a.Name, Kind: a.Kind, KindText: tr(lang, "u_kind_"+a.Kind), Role: a.Role.String(), Group: a.Group, OTP: a.OTPOn, Disabled: a.Disabled,
			Self: a.ID == me.ID, Token: a.Kind == kindToken, Created: a.Created.Local().Format("2006-01-02")}
		if !a.Last.IsZero() {
			x.Last = a.Last.Local().Format("2006-01-02 15:04")
		}
		if a.Locked.After(now) {
			x.Locked = a.Locked.Local().Format("15:04")
		}
		rows = append(rows, x)
	}
	data["Rows"] = rows
	d.render(w, r, "users", "users", data)
}

// doUsers : 바꾸기 하나 -> 결과 글, 한 번 보여 줄 비밀번호 / 토큰 ("" = 없음)
func (d *daemon) doUsers(r *http.Request, lang string) (string, string) {
	db := d.acctDB()
	if db == nil {
		return tr(lang, "u_nodb"), ""
	}
	ctx, cancel := context.WithTimeout(r.Context(), acctTimeout)
	defer cancel()
	f, me, who := r.Form, d.who(r), d.actor(r)
	act, id := f.Get("action"), f.Get("id")
	if act == "add" {
		a, secret, err := newAccount(d.cfg, id, f.Get("role"), f.Get("group"), f.Get("name"), f.Get("kind"))
		if err == nil {
			err = insertAccount(ctx, db, a)
		}
		if err != nil {
			return tr(lang, "fail") + err.Error(), ""
		}
		d.reloadAccounts()
		logf("account created : %s %s %s (%s)", a.ID, a.Kind, accountRoleText(a), who)
		switch a.Kind {
		case kindToken:
			return fmt.Sprintf(tr(lang, "u_made_token"), a.ID), secret
		case kindGroup:
			return fmt.Sprintf(tr(lang, "u_made_group"), a.ID), secret
		}
		return fmt.Sprintf(tr(lang, "u_made"), a.ID), secret
	}
	a, err := getAccount(ctx, db, id)
	switch {
	case err != nil:
		return tr(lang, "u_db") + err.Error(), ""
	case a == nil:
		return fmt.Sprintf(tr(lang, "u_noacct"), id), ""
	}
	set, _ := loadAccounts(ctx, db)
	lastAdmin := a.Role == roleAdmin && a.Kind == kindPerson && !a.Disabled && newAccountSet(set).admins() <= 1
	var sets, msg, secret string
	var args []any
	switch act {
	case "role":
		role, ok := parseRole(f.Get("role"))
		grp := f.Get("group")
		switch {
		case !ok:
			return tr(lang, "u_bad_role"), ""
		case a.ID == me.ID:
			return tr(lang, "u_self_role"), ""
		case lastAdmin && role != roleAdmin:
			return tr(lang, "u_last_admin_role"), ""
		case role == roleOperator && d.cfg.group(grp) == nil:
			return tr(lang, "u_op_group"), ""
		}
		if role != roleOperator && role != roleViewer {
			grp = ""
		}
		if grp != "" && d.cfg.group(grp) == nil {
			return tr(lang, "u_op_group"), ""
		}
		sets, args, msg = "role = ?, grp = ?, gen = gen + 1", []any{role.String(), grp}, fmt.Sprintf(tr(lang, "u_role_done"), a.ID, accountRoleText(&account{Role: role, Group: grp}))
	case "reset_pw":
		if !a.pwLogin() {
			return tr(lang, "u_token_nopw"), ""
		}
		secret = tempPassword()
		h, err := hashPassword(secret)
		if err != nil {
			return tr(lang, "fail") + err.Error(), ""
		}
		sets, args, msg = "pw_hash = ?, pw_reset = 1, fail = 0, locked_until = NULL, gen = gen + 1", []any{h}, fmt.Sprintf(tr(lang, "u_pw_temp"), a.ID)
		if a.Kind == kindGroup { // 그룹 = 여럿이 쓰니 바꾸라 하지 않음
			sets, msg = "pw_hash = ?, pw_reset = 0, fail = 0, locked_until = NULL, gen = gen + 1", fmt.Sprintf(tr(lang, "u_pw_new"), a.ID)
		}
	case "reset_otp":
		if a.Kind != kindPerson {
			return tr(lang, "u_otp_person"), ""
		}
		sets, msg = "otp_on = 0, otp_secret = '', otp_last = 0, gen = gen + 1", fmt.Sprintf(tr(lang, "u_otp_reset"), a.ID)
	case "token":
		if a.Kind != kindToken {
			return tr(lang, "u_token_only"), ""
		}
		secret = newToken()
		sets, args, msg = "token_hash = ?", []any{hashToken(secret)}, fmt.Sprintf(tr(lang, "u_token_new"), a.ID)
	case "disable", "enable":
		switch {
		case a.ID == me.ID:
			return tr(lang, "u_self_disable"), ""
		case lastAdmin && act == "disable":
			return tr(lang, "u_last_admin_disable"), ""
		}
		sets, msg = "disabled = 0", fmt.Sprintf(tr(lang, "u_enabled"), a.ID)
		if act == "disable" {
			sets, msg = "disabled = 1, gen = gen + 1", fmt.Sprintf(tr(lang, "u_disabled_msg"), a.ID)
		}
	case "unlock":
		sets, msg = "fail = 0, locked_until = NULL", fmt.Sprintf(tr(lang, "u_unlocked"), a.ID)
	case "delete":
		switch {
		case a.ID == me.ID:
			return tr(lang, "u_self_delete"), ""
		case lastAdmin:
			return tr(lang, "u_last_admin_delete"), ""
		}
		if _, err := db.ExecContext(ctx, "DELETE FROM account WHERE id = ?", a.ID); err != nil {
			return tr(lang, "u_db") + err.Error(), ""
		}
		d.reloadAccounts()
		logf("account deleted : %s (%s)", a.ID, who)
		return fmt.Sprintf(tr(lang, "u_deleted"), a.ID), ""
	default:
		return tr(lang, "u_bad_action"), ""
	}
	if err := updateAccount(ctx, db, a.ID, sets, args...); err != nil {
		return tr(lang, "u_db") + err.Error(), ""
	}
	d.reloadAccounts()
	logf("account %s : %s (%s)", act, a.ID, who)
	return msg, secret
}
