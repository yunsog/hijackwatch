// SPDX-License-Identifier: Apache-2.0

package main

// dump.go : 봉수대 kafka_dump 파일 읽기 (표본 재생, 시험용) + openbmp 메시지 나누기
//
// kafka_dump 레코드 하나 (봉수대 tools/kafka_dump/main.go) :
//   "partition \t offset \t 시각ms \t key 길이 \t value 길이 \n" + key + value + "\n"
// value = openbmp 메시지 (봉수대 docs/kafka.md 2 장) :
//   "V: 1.7\nC_HASH_ID: ...\nT: unicast_prefix\nL: 336\nR: 1\n\n" + 줄들 (줄마다 \n)

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const maxRecord = 64 << 20 // 레코드 하나 최대 (봉수대 Kafka 묶음 최대 4 MB)

// MsgFunc : 메시지 하나 (종류 = T 머리, 몸통 = 줄들) 를 받는 함수
type MsgFunc func(kind string, body string) error

// openDump : 파일 열기 (.gz 면 풀면서)
func openDump(path string) (io.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return bufio.NewReaderSize(f, 1<<20), func() { f.Close() }, nil
	}
	z, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return bufio.NewReaderSize(z, 1<<20), func() { z.Close(); f.Close() }, nil
}

// ReadDump : kafka_dump 파일의 레코드마다 메시지를 나눠 fn 에 넘김
func ReadDump(path string, fn MsgFunc) error {
	r, done, err := openDump(path)
	if err != nil {
		return err
	}
	defer done()
	br := r.(*bufio.Reader)
	for {
		klen, vlen, err := readDumpHead(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		buf := make([]byte, klen+vlen+1)
		if _, err := io.ReadFull(br, buf); err != nil {
			return fmt.Errorf("record body : %w", err)
		}
		kind, body, err := SplitMsg(string(buf[klen : klen+vlen]))
		if err != nil {
			continue // 머리가 이상한 메시지는 그것만 버림
		}
		if err := fn(kind, body); err != nil {
			return err
		}
	}
}

// readDumpHead : 레코드 머리 줄 -> key / value 길이
func readDumpHead(br *bufio.Reader) (klen, vlen int, err error) {
	line, err := br.ReadString('\n')
	if err != nil {
		if err == io.EOF && line == "" {
			return 0, 0, io.EOF
		}
		return 0, 0, fmt.Errorf("record header : %w", err)
	}
	f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
	if len(f) != 5 {
		return 0, 0, fmt.Errorf("record header field count %d", len(f))
	}
	klen, err1 := strconv.Atoi(f[3])
	vlen, err2 := strconv.Atoi(f[4])
	if err1 != nil || err2 != nil || klen < 0 || vlen < 0 || klen+vlen > maxRecord {
		return 0, 0, errors.New("bad record header length : " + line)
	}
	return klen, vlen, nil
}

// SplitMsg : openbmp 메시지 -> (T 머리 값, 몸통)
func SplitMsg(msg string) (kind, body string, err error) {
	head, body, ok := strings.Cut(msg, "\n\n")
	if !ok {
		return "", "", errors.New("no header end (blank line)")
	}
	for _, h := range strings.Split(head, "\n") {
		if v, ok := strings.CutPrefix(h, "T: "); ok {
			return v, body, nil
		}
	}
	return "", "", errors.New("no T header")
}

// EachLine : 몸통의 줄마다 fn (빈 줄은 건너뜀)
func EachLine(body string, fn func(line string)) {
	for body != "" {
		line, rest, _ := strings.Cut(body, "\n")
		if line != "" {
			fn(line)
		}
		body = rest
	}
}
