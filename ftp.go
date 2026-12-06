// SPDX-License-Identifier: Apache-2.0

package main

// ftp.go : FTP 파일 하나 받기 (RFC 959 + EPSV RFC 2428). RADB / NTTCOM 덤프가 FTP 로만 열려 있어서 (2026-11-23).
//
// 순서 : 연결 -> 220 -> USER anonymous / PASS -> TYPE I -> EPSV (안 되면 PASV) -> 데이터 연결 -> RETR -> 받기 -> 226 -> QUIT
// 데이터 연결 주소는 서버가 알려준 주소가 아니라 제어 연결의 주소 + 알려준 포트 (다른 곳으로 끌려가지 않게).
// 응답 여러 줄 ("226-..." ... "226 ...") 은 net/textproto 가 처리.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ftpGet : ftp://호스트[:포트]/경로 를 w 로 받음 (limit 바이트 넘으면 오류). 받은 바이트 수
func ftpGet(rawURL string, w io.Writer, limit int64, timeout time.Duration) (int64, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ftp" || u.Path == "" {
		return 0, fmt.Errorf("not an ftp URL : %s", rawURL)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "21")
	}
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("tcp", host, 30*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	tp := textproto.NewConn(conn)
	if err := ftpLogin(tp); err != nil {
		return 0, err
	}
	port, err := ftpPassive(tp)
	if err != nil {
		return 0, err
	}
	dhost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	data, err := net.DialTimeout("tcp", net.JoinHostPort(dhost, strconv.Itoa(port)), 30*time.Second)
	if err != nil {
		return 0, err
	}
	defer data.Close()
	data.SetDeadline(deadline)
	if _, err := ftpCmd(tp, "RETR "+u.Path, 1); err != nil { // 125 / 150
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(data, limit+1))
	data.Close()
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("size limit of %d bytes exceeded", limit)
	}
	if _, _, err := tp.ReadResponse(226); err != nil {
		return n, fmt.Errorf("after receive : %w", err)
	}
	tp.Cmd("QUIT")
	return n, nil
}

// ftpCmd : 명령 하나 보내고 응답 (expect = 응답 코드 첫 자리, 1 이면 1xx)
func ftpCmd(tp *textproto.Conn, cmd string, expect int) (string, error) {
	id, err := tp.Cmd("%s", cmd)
	if err != nil {
		return "", err
	}
	tp.StartResponse(id)
	defer tp.EndResponse(id)
	_, msg, err := tp.ReadResponse(expect)
	if err != nil {
		name, _, _ := strings.Cut(cmd, " ")
		return "", fmt.Errorf("ftp %s : %w", name, err)
	}
	return msg, nil
}

// ftpLogin : 인사 220, 익명 로그인, 2 진 모드
func ftpLogin(tp *textproto.Conn) error {
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fmt.Errorf("ftp greeting : %w", err)
	}
	id, err := tp.Cmd("USER anonymous")
	if err != nil {
		return err
	}
	tp.StartResponse(id)
	code, _, err := tp.ReadResponse(0)
	tp.EndResponse(id)
	if err != nil && code != 331 && code != 230 {
		return fmt.Errorf("ftp USER : %w", err)
	}
	if code == 331 {
		if _, err := ftpCmd(tp, "PASS anonymous@", 230); err != nil {
			return err
		}
	} else if code != 230 {
		return fmt.Errorf("ftp USER : reply %d", code)
	}
	_, err = ftpCmd(tp, "TYPE I", 200)
	return err
}

// ftpPassive : 데이터 연결 포트 (EPSV "(|||포트|)", 안 되면 PASV "(h1,h2,h3,h4,p1,p2)")
func ftpPassive(tp *textproto.Conn) (int, error) {
	if msg, err := ftpCmd(tp, "EPSV", 229); err == nil {
		return parseEPSV(msg)
	}
	msg, err := ftpCmd(tp, "PASV", 227)
	if err != nil {
		return 0, err
	}
	return parsePASV(msg)
}

// parseEPSV : "Entering Extended Passive Mode (|||6446|)" -> 6446
func parseEPSV(msg string) (int, error) {
	i, j := strings.Index(msg, "(|||"), strings.LastIndex(msg, "|)")
	if i < 0 || j < i+4 {
		return 0, errors.New("bad EPSV reply : " + msg)
	}
	return checkPort(strconv.Atoi(msg[i+4 : j]))
}

// parsePASV : "Entering Passive Mode (192,0,2,1,25,10)" -> 25*256+10
func parsePASV(msg string) (int, error) {
	i, j := strings.IndexByte(msg, '('), strings.IndexByte(msg, ')')
	if i < 0 || j < i {
		return 0, errors.New("bad PASV reply : " + msg)
	}
	f := strings.Split(msg[i+1:j], ",")
	if len(f) != 6 {
		return 0, errors.New("bad PASV reply : " + msg)
	}
	p1, e1 := strconv.Atoi(strings.TrimSpace(f[4]))
	p2, e2 := strconv.Atoi(strings.TrimSpace(f[5]))
	if e1 != nil || e2 != nil || p1 < 0 || p1 > 255 || p2 < 0 || p2 > 255 {
		return 0, errors.New("PASV port : " + msg)
	}
	return checkPort(p1*256+p2, nil)
}

func checkPort(p int, err error) (int, error) {
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf("bad data port : %d", p)
	}
	return p, nil
}
