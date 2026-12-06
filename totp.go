// SPDX-License-Identifier: Apache-2.0

package main

// totp.go : OTP = TOTP (RFC 6238, HMAC-SHA1, 30 초, 6 자리) 를 직접 구현. Google Authenticator 등 보통 앱과 같은 꼴.
// 코드 검사는 앞뒤 한 칸 (±30 초) 까지, 이미 쓴 칸 (otp_last) 이하는 안 받음 (같은 코드 다시 쓰기 막음).
// 등록 화면의 QR 그림만 rsc.io/qr (BSD, decisions 45) 로 만들고 SVG 로 그림.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html/template"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

const totpStep = 30 // 초

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newOTPSecret : 비밀 키 (20 바이트 = 160 비트, RFC 4226 권고) -> base32
func newOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// totpCode : 칸 (유닉스 초 / 30) 의 6 자리 (RFC 4226 5.3 dynamic truncation)
func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// totpCheck : 코드가 맞으면 그 칸 (0 = 틀림). last = 이미 쓴 칸 (그 이하는 안 받음)
func totpCheck(secret, code string, now time.Time, last int64) int64 {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if err != nil || len(code) != 6 {
		return 0
	}
	t := now.Unix() / totpStep
	for _, s := range []int64{t, t - 1, t + 1} {
		if s > last && hmac.Equal([]byte(totpCode(key, s)), []byte(code)) {
			return s
		}
	}
	return 0
}

// otpURL : 앱에 넣을 주소 (otpauth://totp/발급자:계정?secret=..)
func otpURL(issuer, id, secret string) string {
	v := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+id) + "?" + v.Encode()
}

// qrSVG : 글 -> QR SVG (검은 칸 = path 하나, 둘레 4 칸 흰 여백). 실패면 ""
func qrSVG(text string) template.HTML {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	n := c.Size + 8
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String()) // 숫자와 고정 글뿐
}
