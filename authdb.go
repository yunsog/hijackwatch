// SPDX-License-Identifier: Apache-2.0

package main

// authdb.go : 계정 표 (DB account) + 비밀번호 (PBKDF2-SHA256, Go 표준 crypto/pbkdf2).
//
// 계정 종류 : person = ID / 비밀번호 + OTP 로 화면 로그인, token = Authorization: Bearer 토큰만 (화면 로그인 없음).
// 웹은 DB 를 요청마다 읽지 않음 : accountLoop 가 60 초마다 (그리고 바꾼 뒤 바로) 표 전체를 읽어 d.accts 에 통째로 넣음.
// 읽기 실패 = 직전 것 그대로 (이미 로그인한 사람 / 토큰은 계속, 새 로그인 / 바꾸기만 DB 오류).

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	kindPerson = "person" // 사람 = 비밀번호 + OTP
	kindGroup  = "group"  // 그룹 = 비밀번호만 (여럿이 같이 쓰는 계정, 12-01 사용자)
	kindToken  = "token"  // 토큰 = Authorization: Bearer

	acctReload  = time.Minute      // 표 다시 읽기 간격
	acctTimeout = 10 * time.Second // DB 한 번의 상한
	failMax     = 5                // 이만큼 틀리면 잠금
	failLock    = 15 * time.Minute // 잠금 길이
	pwMin       = 8                // 비밀번호 최소 글자 (12-01 사용자 : 10 -> 8)
)

// pwIter : PBKDF2 반복 (OWASP 2023 권고 SHA-256 600,000). 시험은 줄임
var pwIter = 600000

// accountSchema : 계정 표 (없으면 만듦)
const accountSchema = `CREATE TABLE IF NOT EXISTS account (
  id           VARCHAR(32)      NOT NULL PRIMARY KEY,
  name         VARCHAR(64)      NOT NULL DEFAULT '',
  kind         VARCHAR(8)       NOT NULL DEFAULT 'person',
  role         VARCHAR(16)      NOT NULL,
  grp          VARCHAR(32)      NOT NULL DEFAULT '',
  pw_hash      VARCHAR(160)     NOT NULL DEFAULT '',
  pw_reset     TINYINT(1)       NOT NULL DEFAULT 0,
  otp_secret   VARCHAR(64)      NOT NULL DEFAULT '',
  otp_on       TINYINT(1)       NOT NULL DEFAULT 0,
  otp_last     BIGINT           NOT NULL DEFAULT 0,
  token_hash   CHAR(64)         NOT NULL DEFAULT '',
  gen          INT UNSIGNED     NOT NULL DEFAULT 1,
  disabled     TINYINT(1)       NOT NULL DEFAULT 0,
  fail         INT              NOT NULL DEFAULT 0,
  locked_until DATETIME         NULL,
  created      DATETIME         NOT NULL,
  last_login   DATETIME         NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// account : 계정 하나 (표 한 줄)
type account struct {
	ID, Name, Kind string
	Role           Role
	Group          string
	PwHash         string
	PwReset        bool
	OTPSecret      string
	OTPOn          bool
	OTPLast        int64
	TokenHash      string
	Gen            uint32
	Disabled       bool
	Fail           int
	Locked         time.Time // 잠금 끝 (zero = 안 잠김)
	Created, Last  time.Time
}

// accountSet : 메모리에 읽어 둔 계정 전체 (통째로 바꿈 = 읽는 쪽은 잠금 없음)
type accountSet struct {
	byID    map[string]*account
	byToken map[string]*account // 토큰 SHA-256 hex -> 계정
	list    []*account          // ID 순 (계정 화면)
}

// newAccountSet : 목록 -> 찾기 표
func newAccountSet(list []*account) *accountSet {
	s := &accountSet{byID: map[string]*account{}, byToken: map[string]*account{}, list: list}
	for _, a := range list {
		s.byID[a.ID] = a
		if a.TokenHash != "" {
			s.byToken[a.TokenHash] = a
		}
	}
	return s
}

// admins : 사용 중인 Admin 사람 계정 수 (마지막 Admin 은 지우기 / 내리기 / 멈추기 안 됨)
func (s *accountSet) admins() int {
	n := 0
	for _, a := range s.list {
		if a.Role == roleAdmin && a.Kind == kindPerson && !a.Disabled {
			n++
		}
	}
	return n
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

// checkID : 계정 ID = 영문 소문자 / 숫자 / . _ - (2 ~ 32 글자)
func checkID(id string) error {
	if !idRe.MatchString(id) {
		return errors.New("ID = lowercase letters / digits / . _ - , 2 ~ 32 characters (first must be a letter / digit)")
	}
	return nil
}

// --- 비밀번호 ---

// hashPassword : "pbkdf2-sha256$반복$salt$hash" (base64)
func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pwIter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// checkPassword : 저장된 꼴로 다시 셈해 비교 (시간 차이 없이)
func checkPassword(stored, pw string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(f[2])
	want, err3 := base64.RawStdEncoding.DecodeString(f[3])
	if err != nil || err2 != nil || err3 != nil || iter < 1 || iter > 10000000 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// checkNewPassword : 새 비밀번호 규칙 (길이만, 글자 종류는 묻지 않음 = NIST 800-63B)
func checkNewPassword(pw, id string) error {
	switch {
	case len([]rune(pw)) < pwMin:
		return fmt.Errorf("password must be at least %d characters", pwMin)
	case len(pw) > 128:
		return errors.New("password must be at most 128 bytes")
	case strings.EqualFold(pw, id):
		return errors.New("password must differ from the ID")
	}
	return nil
}

// tempPassword : 임시 비밀번호 (Admin 초기화 / 첫 계정, 첫 로그인 때 바꿈)
func tempPassword() string { return randText(12) }

// --- 표 읽기 / 쓰기 ---

const acctCols = "id, name, kind, role, grp, pw_hash, pw_reset, otp_secret, otp_on, otp_last, token_hash, gen, disabled, fail, locked_until, created, last_login"

// loadAccounts : 표 전체 (ID 순)
func loadAccounts(ctx context.Context, db *sql.DB) ([]*account, error) {
	return queryAccounts(ctx, db, "1 = 1")
}

// getAccount : 계정 하나를 DB 에서 바로 (로그인 / 바꾸기 = 메모리 것은 60 초 늦을 수 있음). 없으면 nil
func getAccount(ctx context.Context, db *sql.DB, id string) (*account, error) {
	list, err := queryAccounts(ctx, db, "id = ?", id)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// queryAccounts : 조건에 맞는 계정 (ID 순). where 는 코드에 박힌 글 + ? 값
func queryAccounts(ctx context.Context, db *sql.DB, where string, args ...any) ([]*account, error) {
	rs, err := db.QueryContext(ctx, "SELECT "+acctCols+" FROM account WHERE "+where+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []*account
	for rs.Next() {
		var a account
		var role string
		var locked, last sql.NullTime
		if err := rs.Scan(&a.ID, &a.Name, &a.Kind, &role, &a.Group, &a.PwHash, &a.PwReset, &a.OTPSecret, &a.OTPOn, &a.OTPLast, &a.TokenHash,
			&a.Gen, &a.Disabled, &a.Fail, &locked, &a.Created, &last); err != nil {
			return nil, err
		}
		r, ok := parseRole(role)
		if !ok {
			log.Printf("account %s : unknown role %q (skipped)", a.ID, role)
			continue
		}
		a.Role, a.Locked, a.Last = r, locked.Time, last.Time
		out = append(out, &a)
	}
	return out, rs.Err()
}

// insertAccount : 새 계정 (같은 ID 가 있으면 오류)
func insertAccount(ctx context.Context, db *sql.DB, a *account) error {
	_, err := db.ExecContext(ctx, "INSERT INTO account (id, name, kind, role, grp, pw_hash, pw_reset, token_hash, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())",
		a.ID, a.Name, a.Kind, a.Role.String(), a.Group, a.PwHash, a.PwReset, a.TokenHash)
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == 1062 { // ER_DUP_ENTRY
		return fmt.Errorf("ID already exists : %s", a.ID)
	}
	return err
}

// updateAccount : 칸 몇 개 바꾸기 (sets = "칸 = ?, ..", 이름은 코드에 박힌 것만)
func updateAccount(ctx context.Context, db *sql.DB, id, sets string, args ...any) error {
	res, err := db.ExecContext(ctx, "UPDATE account SET "+sets+" WHERE id = ?", append(args, id)...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var x int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM account WHERE id = ?", id).Scan(&x); err == nil && x == 0 {
			return fmt.Errorf("no such account : %s", id)
		}
	}
	return nil
}

// --- 메모리로 읽기 ---

// acctDB : 계정 표를 쓸 DB (없으면 nil = 새 로그인 / 바꾸기 안 됨)
func (d *daemon) acctDB() *sql.DB {
	if w := d.dbw(); w != nil {
		return w.db
	}
	return nil
}

// reloadAccounts : 표를 다시 읽어 d.accts 에 (실패 = 직전 것 그대로)
func (d *daemon) reloadAccounts() error {
	db := d.acctDB()
	if db == nil {
		return errors.New("DB not connected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), acctTimeout)
	defer cancel()
	if !d.acctTable.Load() {
		if _, err := db.ExecContext(ctx, accountSchema); err != nil {
			return err
		}
		d.acctTable.Store(true)
	}
	list, err := loadAccounts(ctx, db)
	if err != nil {
		return err
	}
	d.accts.Store(newAccountSet(list))
	return nil
}

// accountLoop : 60 초마다 다시 읽기 (goroutine). 바뀐 뒤에는 그 화면이 reloadAccounts 를 바로 부름
func (d *daemon) accountLoop() {
	var last string
	for {
		err := d.reloadAccounts()
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != last { // 같은 오류는 한 번만
			if err != nil {
				log.Printf("account table read failed (keeping previous) : %v", err)
			} else if last != "" {
				log.Printf("account table read works again")
			}
			last = msg
		}
		time.Sleep(acctReload)
	}
}

// startAuth : 로그인을 쓰면 쿠키 키를 읽고 계정 표 읽기를 시작
func (d *daemon) startAuth() error {
	if !d.cfg.AuthOn {
		return nil
	}
	k, err := loadSessionKey(d.statePath("session.key"))
	if err != nil {
		return fmt.Errorf("login cookie key : %v", err)
	}
	d.sessKey = k
	d.accts.Store(newAccountSet(nil))
	go d.accountLoop()
	return nil
}

// --- 명령 : hijackwatch -useradd ---

// userAdd : 서버에서 계정 만들기 (첫 Admin, 또는 토큰 계정). 임시 비밀번호 / 토큰을 한 번 출력
func userAdd(conf, id, role, group, name string, token bool) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if cfg.DB.Host == "" {
		return errors.New("config [db] host is missing (accounts live in the DB account table)")
	}
	kind := kindPerson
	if token {
		kind = kindToken
	}
	a, secret, err := newAccount(cfg, id, role, group, name, kind)
	if err != nil {
		return err
	}
	db, err := openDB(cfg.DB)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), acctTimeout)
	defer cancel()
	if _, err := db.ExecContext(ctx, accountSchema); err != nil {
		return err
	}
	if err := insertAccount(ctx, db, a); err != nil {
		return err
	}
	if token {
		fmt.Printf("Created token account %s (%s). Token (cannot be shown again) :\n%s\n", a.ID, accountRoleText(a), secret)
	} else {
		fmt.Printf("Created account %s (%s). Temporary password (change it and register OTP at first login) :\n%s\n", a.ID, accountRoleText(a), secret)
	}
	return nil
}

// pwLogin : 비밀번호로 로그인하는 계정 (사람 / 그룹)
func (a *account) pwLogin() bool { return a.Kind == kindPerson || a.Kind == kindGroup }

// newAccount : 값 검사 + 새 계정 (사람 = 임시 비밀번호 (첫 로그인 때 바꿈), 그룹 = 비밀번호 (바꾸라 하지 않음), 토큰 = 새 토큰).
// secret = 한 번 보여 줄 비밀번호 / 토큰
func newAccount(cfg *Config, id, role, group, name, kind string) (*account, string, error) {
	if err := checkID(id); err != nil {
		return nil, "", err
	}
	if kind != kindPerson && kind != kindGroup && kind != kindToken {
		return nil, "", errors.New("kind = person / group / token")
	}
	r, ok := parseRole(role)
	if !ok {
		return nil, "", errors.New("role = viewer / operator / admin")
	}
	if r == roleOperator {
		if cfg.group(group) == nil {
			return nil, "", fmt.Errorf("Operator group = one of config [auth] group.<key> (%s)", strings.Join(cfg.groupKeys(), ", "))
		}
	} else if r != roleViewer || (group != "" && cfg.group(group) == nil) {
		if r == roleViewer {
			return nil, "", fmt.Errorf("Viewer group = empty (all) or one of config [auth] group.<key> (%s)", strings.Join(cfg.groupKeys(), ", "))
		}
		group = ""
	}
	a := &account{ID: id, Name: strings.TrimSpace(name), Role: r, Group: group, Kind: kind}
	if len(a.Name) > 64 {
		return nil, "", errors.New("name must be at most 64 bytes")
	}
	if kind == kindToken {
		tok := newToken()
		a.TokenHash = hashToken(tok)
		return a, tok, nil
	}
	pw := tempPassword()
	h, err := hashPassword(pw)
	if err != nil {
		return nil, "", err
	}
	a.PwHash, a.PwReset = h, kind == kindPerson
	return a, pw, nil
}

// accountRoleText : "Operator skb" 꼴
func accountRoleText(a *account) string {
	if a.Group != "" {
		return a.Role.Label() + " " + a.Group
	}
	return a.Role.Label()
}
