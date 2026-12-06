// SPDX-License-Identifier: Apache-2.0

package main

// feed.go : 봉수대 줄 스트림 받기 (명세 = 봉수대 docs/kafka.md 9 장, 0.5.0~)
//
// 연결 -> (선택) "views=in-pre,loc-rib\n" 보냄 -> 줄을 받아 묶음으로 main 루프에 넘김.
// 줄 = "<토픽>\t<Kafka 와 같은 TSV>" 또는 "stream\t<hello | snapshot_end | keepalive | error>\t...".
// 끊기면 (오류, 90 초 동안 줄 없음) main 에 알리고 기다렸다가 다시 붙음 (5 초부터 두 배씩, 60 초까지).
// 다시 붙으면 봉수대가 스냅숏부터 다시 보냄 (offset 같은 것이 필요 없음).
// 이 goroutine 은 상태를 갖지 않음 : 줄을 나르기만 함 (판정 / 의심 건은 main 루프 하나에서).
// 판 올리기 (handover.go) : pause 를 받으면 줄 경계에서 멈추고 연결 + 남은 바이트를 main 에 넘김 (닫지 않음).

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

const (
	feedIdle      = 90 * time.Second // 이 시간 동안 줄이 없으면 끊긴 것 (봉수대 keepalive 30 초)
	feedBatch     = 4096             // 묶음 하나의 줄 수
	feedReadBuf   = 1 << 20          // 줄 하나 최대 (넘는 줄은 버리고 셈)
	feedBackoff0  = 5 * time.Second
	feedBackoffHi = 60 * time.Second
	feedStable    = 5 * time.Minute // 이만큼 붙어 있었으면 다음 기다림을 처음 값으로
)

// feedMsg : feed -> main 루프
type feedMsg struct {
	lines []string  // 줄 묶음 (순서 그대로)
	long  int       // 이 묶음 사이에 버린 긴 줄 수
	err   error     // 연결이 끊김 (lines 없음)
	up    string    // 새로 붙음 (주소)
	hand  *feedHand // 판 올리기 : 읽기를 멈추고 연결을 넘김 (conn = nil 이면 붙어 있지 않았음)
}

// feedHand : 판 올리기로 넘기는 연결. rest = 받았지만 아직 main 에 넘기지 않은 바이트 (줄 일부 / 여러 줄)
type feedHand struct {
	conn net.Conn
	rest []byte
}

// feedCtl : main -> feed (판 올리기, handover.go)
type feedCtl struct {
	pause  chan struct{}  // 하나 보내면 줄 경계에서 읽기를 멈추고 feedMsg.hand 를 보냄
	resume chan *feedHand // 판 올리기를 그만두면 넘겼던 것을 돌려받아 이어 읽음
}

func newFeedCtl() *feedCtl {
	return &feedCtl{pause: make(chan struct{}, 1), resume: make(chan *feedHand)}
}

var errHandover = errors.New("connection handed over by upgrade")

// runFeed : 끝없이 붙고 받음. stop 이 닫히면 끝. inh = 판 올리기로 이어받은 연결 (없으면 nil)
func runFeed(addr, views string, out chan<- feedMsg, stop <-chan struct{}, ctl *feedCtl, inh *feedHand) {
	wait := feedBackoff0
	for {
		t0 := time.Now()
		var err error
		if inh != nil && inh.conn != nil {
			err = feedConn(inh, out, stop, ctl) // 이어받은 연결 : views / 붙음 알림 없이 그대로 읽음
		} else {
			err = feedOnce(addr, views, out, stop, ctl)
		}
		inh = nil
		if errors.Is(err, errHandover) { // 판 올리기 : exec 를 기다림, 그만두면 돌려받아 이어 읽음
			select {
			case <-stop:
				return
			case inh = <-ctl.resume:
				continue
			}
		}
		select {
		case <-stop:
			return
		default:
		}
		out <- feedMsg{err: err}
		if time.Since(t0) > feedStable {
			wait = feedBackoff0
		}
		select {
		case <-stop:
			return
		case <-ctl.pause: // 붙어 있지 않을 때의 판 올리기 = 넘길 연결 없음
			out <- feedMsg{hand: &feedHand{}}
			select {
			case <-stop:
				return
			case <-ctl.resume:
			}
		case <-time.After(wait):
		}
		if wait *= 2; wait > feedBackoffHi {
			wait = feedBackoffHi
		}
	}
}

// feedOnce : 한 번 붙어서 끊길 때까지 (또는 판 올리기)
func feedOnce(addr, views string, out chan<- feedMsg, stop <-chan struct{}, ctl *feedCtl) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	if views != "" {
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(conn, "views=%s\n", views); err != nil {
			conn.Close()
			return err
		}
	}
	out <- feedMsg{up: addr}
	return feedConn(&feedHand{conn: conn}, out, stop, ctl)
}

// feedConn : 연결 하나를 읽음. 판 올리기면 연결을 닫지 않고 넘김 (errHandover)
func feedConn(h *feedHand, out chan<- feedMsg, stop <-chan struct{}, ctl *feedCtl) error {
	conn := h.conn
	var handing atomic.Bool
	done := make(chan struct{})
	go func() { // stop = 연결을 닫아 읽기를 끝냄, pause = 읽기를 깨움 (지난 시각으로)
		select {
		case <-stop:
			conn.Close()
		case <-ctl.pause:
			handing.Store(true)
			conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	err := readFeed(conn, io.MultiReader(bytes.NewReader(h.rest), conn), out, &handing)
	close(done)
	if !errors.Is(err, errHandover) {
		conn.Close()
	}
	return err
}

// readFeed : 줄을 읽어 묶음으로 보냄.
// 묶음은 다 차거나, 받아 둔 바이트에 온전한 줄이 더 없을 때 (= 다음 읽기가 기다려야 할 때) 보냄 : 바쁠 때는 큰 묶음, 한가할 때는 바로.
// 읽기 시간 제한은 끊김 판정 (feedIdle) 에만 씀 (줄 중간에 시간이 끝나면 그 줄이 잘리므로 짧은 제한은 쓰지 않음).
// handing (판 올리기) 이면 다 읽은 줄까지 보내고, 남은 바이트 (줄 일부 / 받아 둔 것) 와 연결을 넘김
func readFeed(conn net.Conn, r io.Reader, out chan<- feedMsg, handing *atomic.Bool) error {
	br := bufio.NewReaderSize(r, feedReadBuf)
	batch := make([]string, 0, feedBatch)
	long := 0
	send := func() {
		if len(batch) > 0 || long > 0 {
			out <- feedMsg{lines: batch, long: long}
			batch, long = make([]string, 0, feedBatch), 0
		}
	}
	hand := func(rest []byte) error {
		send()
		out <- feedMsg{hand: &feedHand{conn: conn, rest: bytes.Clone(rest)}}
		return errHandover
	}
	for {
		if handing.Load() {
			rest, _ := br.Peek(br.Buffered())
			return hand(rest)
		}
		conn.SetReadDeadline(time.Now().Add(feedIdle))
		line, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			batch = append(batch, string(bytes.TrimRight(line, "\r\n")))
			if len(batch) >= feedBatch || !hasLine(br) {
				send()
			}
		case errors.Is(err, bufio.ErrBufferFull):
			long++
			if err := skipLine(br); err != nil {
				send()
				return err
			}
		case handing.Load() && isTimeout(err): // 판 올리기로 깨움 : line = 줄 일부 (받아 둔 것 전부)
			return hand(line)
		case err == io.EOF:
			send()
			return errors.New("Bongsudae closed the connection")
		default:
			send()
			if isTimeout(err) {
				return fmt.Errorf("no lines for %v", feedIdle)
			}
			return err
		}
	}
}

// hasLine : 받아 둔 바이트에 온전한 줄이 있는지 (줄 일부만 있으면 다음 읽기가 기다림 = 지금 보내야 함)
func hasLine(br *bufio.Reader) bool {
	b, _ := br.Peek(br.Buffered())
	return bytes.IndexByte(b, '\n') >= 0
}

// skipLine : 너무 긴 줄의 나머지를 버림
func skipLine(br *bufio.Reader) error {
	for {
		_, err := br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
