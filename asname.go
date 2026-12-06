// SPDX-License-Identifier: Apache-2.0

package main

// asname.go : AS 이름 (화면 / AS Path 그래프 / 이력). 원본 = RIPE asnames 하나
//   (https://ftp.ripe.net/ripe/asnames/asn.txt, 한 줄 "6939 HURRICANE - Hurricane Electric LLC, US"), 하루 한 번 받음.
//   읽을 때 화면 이름으로 만들어 저장 : 나라 빼고, " - " 를 " " 로, 22 글자 (넘으면 20 글자 + "..")
//   = "HURRICANE Hurricane .." (12-03 사용자 : nms asn.short 를 뽑은 짧은 이름 파일은 없앰)

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	asnURL      = "https://ftp.ripe.net/ripe/asnames/asn.txt"
	asnInterval = 24 * time.Hour
	asnMax      = 1 << 20 // 줄 수 상한 (지금 약 12 만)
	shortMax    = 22      // 짧은 이름 글자 수 (넘으면 20 글자 + "..". nms 는 16, 11-26 사용자 : 6 글자 더)
)

// ASNames : 한 번 만들면 바꾸지 않음 (새로 받으면 통째로 바꿈 = 잠금 없이 읽어도 됨)
type ASNames struct {
	name map[uint32]string // AS 번호 -> 화면 이름 (이미 22 글자로 자른 것)
}

var reASNLine = regexp.MustCompile(`^(\d+) (.+), (\S+)\s*$`)

// LoadASNames : asn.txt 를 읽어 화면 이름 표를 만듦 (파일이 없으면 빈 표)
func LoadASNames(asnFile string) (*ASNames, error) {
	a := &ASNames{name: map[uint32]string{}}
	if asnFile == "" {
		return a, nil
	}
	err := eachLine(asnFile, func(line string) {
		m := reASNLine.FindStringSubmatch(line) // m[1] = 번호, m[2] = 이름, m[3] = 나라 (버림)
		if m == nil {
			return
		}
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err == nil && len(a.name) < asnMax {
			a.name[uint32(n)] = shortText(strings.Replace(stripASPrefix(m[2], m[1]), " - ", " ", 1), shortMax)
		}
	})
	if err != nil && !os.IsNotExist(err) {
		return a, err
	}
	return a, nil
}

// stripASPrefix : 이름이 "AS<번호>" 로 시작하면 그 부분과 뒤 구분 (공백 / - / , / :) 을 지움 (남는 게 없으면 그대로)
func stripASPrefix(name, asn string) string {
	rest, ok := strings.CutPrefix(name, "AS"+asn)
	if !ok || (rest != "" && rest[0] >= '0' && rest[0] <= '9') { // "AS1234" 가 "AS12345" 의 앞이면 아님
		return name
	}
	rest = strings.TrimLeft(rest, " -,:")
	if rest == "" {
		return name
	}
	return rest
}

func eachLine(path string, fn func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		fn(sc.Text())
	}
	return sc.Err()
}

// shortText : 글자 수 상한 (넘으면 n-2 글자 + "..", nms mkshort 와 같음)
func shortText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-2]) + ".."
}

// Short : 화면 이름 (없으면 "AS<번호>"). nil 이어도 됨
func (a *ASNames) Short(as uint32) string {
	if a != nil {
		if n := a.name[as]; n != "" {
			return n
		}
	}
	return "AS" + strconv.FormatUint(uint64(as), 10)
}

// Len : 이름 수
func (a *ASNames) Len() int {
	if a == nil {
		return 0
	}
	return len(a.name)
}

// asnResult : 받기 goroutine -> main
type asnResult struct {
	names *ASNames
	err   error
}

// maybeFetchASN : asn.txt 가 하루 넘게 오래되면 받고 새 표를 만듦 (goroutine). true = 시작함
func (d *daemon) maybeFetchASN(out chan<- asnResult) bool {
	file := d.statePath("asn.txt")
	if fi, err := os.Stat(file); err == nil && time.Since(fi.ModTime()) < asnInterval {
		return false
	}
	go func(url string) {
		_, err := fetchOne(url, file)
		names, lerr := LoadASNames(file)
		if err == nil {
			err = lerr
		}
		out <- asnResult{names, err}
	}(d.cfg.ASNURL)
	return true
}
