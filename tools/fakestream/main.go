// SPDX-License-Identifier: Apache-2.0

// fakestream : 시험용 가짜 봉수대 줄 스트림 (봉수대 docs/kafka.md 9 장 꼴).
// 봉수대 kafka_dump 파일 (.gz 가능) 의 줄을 "openbmp.parsed.<T>\t<줄>" 로 보냄 :
//
//	hello -> 덤프 앞 -snap 줄 (스냅숏으로 침) -> snapshot_end -> 나머지 (실시간, -rate = 초당 줄 수) -> keepalive 만 보내며 기다림
//
// 쓰는 법 : go run ./tools/fakestream -dump my.dump.gz -listen 127.0.0.1:5003 [-snap 100000]
// 연결 하나만 받음 (끝나면 다시 기다림). 운영에는 쓰지 않음.
package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	dump := flag.String("dump", "", "kafka_dump 파일")
	listen := flag.String("listen", "127.0.0.1:5003", "주소")
	snap := flag.Int("snap", 100000, "스냅숏으로 칠 앞 줄 수")
	rate := flag.Int("rate", 0, "스냅숏 뒤 (실시간) 초당 줄 수 (0 = 할 수 있는 만큼, 판 올리기 시험용)")
	flag.Parse()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		t0 := time.Now()
		n, err := serve(c, *dump, *snap, *rate)
		log.Printf("%v : %d 줄, %.1f 초 (%v)", c.RemoteAddr(), n, time.Since(t0).Seconds(), err)
		c.Close()
	}
}

// serve : 연결 하나에 덤프 전체를 보내고 keepalive 로 기다림
func serve(c net.Conn, dump string, snap, rate int) (int, error) {
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	views, _ := bufio.NewReader(c).ReadString('\n')
	w := bufio.NewWriterSize(c, 1<<20)
	fmt.Fprintf(w, "stream\thello\tfake\t%s\n", strings.TrimSpace(views))
	n, t0 := 0, time.Now()
	err := eachRecord(dump, func(kind, body string) error {
		for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
			if l == "" {
				continue
			}
			fmt.Fprintf(w, "openbmp.parsed.%s\t%s\n", kind, l)
			if n++; n == snap {
				fmt.Fprintf(w, "stream\tsnapshot_end\t%d\n", n)
				t0 = time.Now()
			}
			if rate > 0 && n > snap && (n-snap)%1000 == 0 { // 실시간 속도 맞추기
				if err := w.Flush(); err != nil {
					return err
				}
				if ahead := time.Duration(float64(n-snap)/float64(rate)*float64(time.Second)) - time.Since(t0); ahead > 0 {
					time.Sleep(ahead)
				}
			}
		}
		return nil
	})
	if err != nil {
		return n, err
	}
	if n < snap {
		fmt.Fprintf(w, "stream\tsnapshot_end\t%d\n", n)
	}
	for {
		fmt.Fprintf(w, "stream\tkeepalive\t%s\n", time.Now().UTC().Format("2006-01-02 15:04:05"))
		if err := w.Flush(); err != nil {
			return n, err
		}
		time.Sleep(30 * time.Second)
	}
}

// eachRecord : kafka_dump 레코드마다 (T 머리, 몸통)
func eachRecord(path string, fn func(kind, body string) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		r = z
	}
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		head, err := br.ReadString('\n')
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		h := strings.Split(strings.TrimSpace(head), "\t")
		if len(h) != 5 {
			return fmt.Errorf("레코드 머리 : %q", head)
		}
		kl, _ := strconv.Atoi(h[3])
		vl, _ := strconv.Atoi(h[4])
		buf := make([]byte, kl+vl+1)
		if _, err := io.ReadFull(br, buf); err != nil {
			return err
		}
		msg := string(buf[kl : kl+vl])
		hd, body, _ := strings.Cut(msg, "\n\n")
		kind := ""
		for _, x := range strings.Split(hd, "\n") {
			if v, ok := strings.CutPrefix(x, "T: "); ok {
				kind = v
			}
		}
		if err := fn(kind, body); err != nil {
			return err
		}
	}
}
