// SPDX-License-Identifier: Apache-2.0

package main

// handover.go : 무중단 판 올리기 (해태 / 봉수대와 같은 방식 : SIGUSR2 -> 같은 pid 가 새 실행 파일을 exec).
// 다시 시작하면 봉수대가 스냅숏 (약 7,000 만 줄, 24 GB, 40 분) 을 처음부터 보내므로, 연결과 메모리 상태를 그대로 넘김.
//
// 옛 판 (SIGUSR2) :
//   1 새 실행 파일 확인 : <새 파일> -c <설정> -handover-check (설정을 받아들이는지, 넘김 형식 판이 같은지). 틀리면 그만둠
//   2 스냅숏 받는 중이면 그만둠 (스냅숏 표시는 넘기지 않음). 메일을 보내는 중이면 끝날 때까지 (최대 2 분)
//   3 봉수대 스트림을 줄 경계에서 멈춤 (다 읽은 줄은 처리, 남은 바이트는 넘김. 최대 2 분)
//   4 HTTP : 듣기 소켓을 복제해 두고 하던 요청만 마침 (최대 30 초). 그동안 오는 연결은 커널이 줄 세워 둠
//   5 DB 쓰기 줄을 비움 (그사이 열림 / 닫힘이 lost 가 되지 않게)
//   6 저장 : events.json (열린 건), handover.bin (이력 + 지금 경로표, 번호 / 가진 peer 수 그대로), handover.json (fd, 남은 바이트, 셈, 라우터 이름)
//   7 SIGTERM 이 와 있으면 그만두고 끝냄. 아니면 fd 의 close-on-exec 를 풀고 exec (같은 pid, 옵션 + -resume)
//   어디서든 실패하면 되돌리고 (스트림 이어 읽기, HTTP 다시, 저장 파일 지움) 옛 판이 계속.
// 새 판 (-resume) : handover.json / .bin 을 읽고 (지움) 연결 / 소켓을 이어받음 -> RPKI / IRR 을 읽는 동안 (약 30 초) 봉수대가 줄을 쌓아 둠
//   -> 이어 읽음 (views 보내기 / 스냅숏 없음). 넘김 파일을 못 읽으면 평소 시작 (스냅숏부터).
// 이 기능이 없는 판에 SIGUSR2 를 보내면 프로세스가 끝남 (systemd 가 다시 띄움) = 처음 넣는 설치는 restart.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	handoverVersion = 1                          // 넘김 형식 판 (바꾸면 옛 판 -> 새 판 넘기기를 그만둠 = restart)
	handoverMagic   = "hijackwatch-handover-2\n" // 2 = 이력 칸에 처음 본 초 (11-27). 읽기는 1 (옛 판이 쓴 것) 도
	handoverMagic1  = "hijackwatch-handover-1\n"
	handoverWait    = 2 * time.Minute
)

// handoverState : handover.json
type handoverState struct {
	Version     int               `json:"version"`
	Time        time.Time         `json:"time"` // 옛 판이 exec 한 시각 (멈춤 시간 셈)
	Args        []string          `json:"args"`
	Stat        daemonStat        `json:"stat"`
	LastMin     daemonStat        `json:"last_min"`
	RouterNames map[string]string `json:"router_names"`
	HistHour    uint32            `json:"hist_hour"`
	FeedFD      int               `json:"feed_fd"` // -1 = 넘긴 연결 없음
	FeedAddr    string            `json:"feed_addr"`
	FeedRest    []byte            `json:"feed_rest"`
	HTTPFD      int               `json:"http_fd"`
	HTTPAddr    string            `json:"http_addr"`
	Blackholes  []bhSaved         `json:"blackholes,omitempty"`   // 블랙홀 경로 표 (11-28, 없으면 = 옛 판 : 빈 표로 시작)
	OwnerPaths  []bhSaved         `json:"owner_paths,omitempty"`  // 주인 경유 경로 표 (11-28, 없으면 빈 표 = 다음 update 부터 채움)
	AspaInvalid []aspaSaved       `json:"aspa_invalid,omitempty"` // ASPA Invalid 경로 표 (12-03, 없으면 빈 표 = 다음 update 부터 채움)
}

// ---- 이력 + 지금 경로표 (바이너리) ----

type binW struct {
	w   *bufio.Writer
	b   [8]byte
	err error
}

func (b *binW) u8(v uint8) {
	if b.err == nil {
		b.err = b.w.WriteByte(v)
	}
}
func (b *binW) u16(v uint16) { binary.LittleEndian.PutUint16(b.b[:], v); b.bytes(b.b[:2]) }
func (b *binW) u32(v uint32) { binary.LittleEndian.PutUint32(b.b[:], v); b.bytes(b.b[:4]) }
func (b *binW) bytes(p []byte) {
	if b.err == nil {
		_, b.err = b.w.Write(p)
	}
}
func (b *binW) addr(a netip.Addr) { // 1 바이트 (4 / 6 / 0 = 없음) + 16 바이트
	switch {
	case a.Is4():
		b.u8(4)
	case a.Is6():
		b.u8(6)
	default:
		b.u8(0)
	}
	x := a.As16()
	if !a.IsValid() {
		x = [16]byte{}
	}
	b.bytes(x[:])
}

type binR struct {
	r   *bufio.Reader
	b   [16]byte
	err error
}

func (b *binR) full(n int) []byte {
	if b.err == nil {
		_, b.err = io.ReadFull(b.r, b.b[:n])
	}
	return b.b[:n]
}
func (b *binR) u8() uint8   { return b.full(1)[0] }
func (b *binR) u16() uint16 { return binary.LittleEndian.Uint16(b.full(2)) }
func (b *binR) u32() uint32 { return binary.LittleEndian.Uint32(b.full(4)) }
func (b *binR) addr() netip.Addr {
	f := b.u8()
	x := [16]byte(b.full(16))
	switch f {
	case 4:
		return netip.AddrFrom16(x).Unmap()
	case 6:
		return netip.AddrFrom16(x)
	}
	return netip.Addr{}
}

// writeStateBin : 이력 (번호 / 칸 / 가진 peer 수 그대로) + 지금 경로표
func writeStateBin(path string, h *History, c *Cur) error {
	return writeStateBinMagic(path, h, c, handoverMagic)
}

// writeStateBinMagic : magic = 판 (1 = 처음 본 초 없음 : 시험에서 옛 판이 쓴 파일을 만들 때)
func writeStateBinMagic(path string, h *History, c *Cur, magic string) error {
	f, err := os.Create(path + ".tmp")
	if err != nil {
		return err
	}
	b := &binW{w: bufio.NewWriterSize(f, 4<<20)}
	b.bytes([]byte(magic))
	b.u32(h.Since)
	b.u32(h.Forget)
	b.u32(uint32(len(h.ents)))
	for i := range h.ents {
		e := &h.ents[i]
		b.bytes(e.k.a[:])
		b.u8(e.k.bits)
		b.u8(e.f)
		u := uint8(0)
		if e.used {
			u = 1
		}
		b.u8(u)
		for _, o := range e.o {
			b.u32(o.Origin)
			b.u32(o.First)
			b.u32(o.Last)
			b.u16(o.Hours)
			b.u16(o.Held)
			if magic != handoverMagic1 {
				b.u32(o.FirstAt)
			}
		}
	}
	b.u32(uint32(len(h.free)))
	for _, id := range h.free {
		b.u32(id)
	}
	b.u32(uint32(len(c.peers)))
	for k, pr := range c.peers {
		b.addr(k.Router)
		b.addr(k.Peer)
		if pr.dense != nil {
			b.u8(1)
			b.u32(uint32(len(pr.dense)))
			b.bytes(pr.dense)
		} else {
			b.u8(0)
			b.u32(uint32(len(pr.small)))
			for id, v := range pr.small {
				b.u32(id)
				b.u8(v)
			}
		}
	}
	b.bytes([]byte(magic)) // 끝 표시 (잘린 파일을 알아봄)
	if b.err == nil {
		b.err = b.w.Flush()
	}
	if e := f.Close(); b.err == nil {
		b.err = e
	}
	if b.err != nil {
		os.Remove(path + ".tmp")
		return b.err
	}
	return os.Rename(path+".tmp", path)
}

// readStateBin : writeStateBin 의 반대 (Held / 번호가 그대로 = cur 가 가리키는 칸이 맞음)
func readStateBin(path string) (*History, *Cur, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b := &binR{r: bufio.NewReaderSize(f, 4<<20)}
	magic := make([]byte, len(handoverMagic))
	if _, err := io.ReadFull(b.r, magic); err != nil || string(magic) != handoverMagic && string(magic) != handoverMagic1 {
		return nil, nil, fmt.Errorf("%s : bad format", path)
	}
	v2 := string(magic) == handoverMagic
	h := NewHistory(0)
	h.Since, h.Forget = b.u32(), b.u32()
	n := b.u32()
	if n > histMaxKeys*2 {
		return nil, nil, fmt.Errorf("%s : history %d slots (over limit)", path, n)
	}
	h.ents = make([]histEntry, n)
	for i := range h.ents {
		e := &h.ents[i]
		e.k.a = pfxKey(b.full(16))
		e.k.bits, e.f, e.used = b.u8(), b.u8(), b.u8() == 1
		for j := range e.o {
			e.o[j] = histOrigin{Origin: b.u32(), First: b.u32(), Last: b.u32(), Hours: b.u16(), Held: b.u16()}
			if v2 {
				e.o[j].FirstAt = b.u32()
			}
		}
		if e.used && e.f < 2 && e.k.bits <= 128 {
			h.ids[e.f][e.k] = uint32(i)
			h.nlen[e.f][e.k.bits]++ // 11-27 : 길이별 수 (Cover) = 전에는 빠져 판 올리기 뒤 그 뒤 새로 안 생긴 길이의 덮는 이력을 못 찾음
		}
	}
	nf := b.u32()
	if nf > n {
		return nil, nil, fmt.Errorf("%s : %d empty numbers (slots %d)", path, nf, n)
	}
	h.free = make([]uint32, nf)
	for i := range h.free {
		h.free[i] = b.u32()
	}
	c := NewCur(h)
	np := b.u32()
	for i := uint32(0); i < np && b.err == nil; i++ {
		k := peerKey{Router: b.addr(), Peer: b.addr()}
		pr := &peerRIB{}
		mode := b.u8()
		cnt := b.u32()
		if mode == 1 { // dense
			if cnt > histMaxKeys*2 {
				return nil, nil, fmt.Errorf("%s : peer route tables %d (over limit)", path, cnt)
			}
			pr.dense = make([]uint8, cnt)
			if b.err == nil {
				_, b.err = io.ReadFull(b.r, pr.dense)
			}
			for _, v := range pr.dense {
				if v != 0 {
					pr.n++
				}
			}
		} else {
			pr.small = make(map[uint32]uint8, cnt)
			for j := uint32(0); j < cnt && b.err == nil; j++ {
				id := b.u32()
				pr.small[id] = b.u8()
			}
			pr.n = len(pr.small)
		}
		c.peers[k] = pr
		c.Routes += pr.n
	}
	want := string(magic) // 끝 표시 = 처음과 같은 판
	if _, err := io.ReadFull(b.r, magic); b.err == nil && (err != nil || string(magic) != want) {
		b.err = fmt.Errorf("%s : no end marker (truncated file)", path)
	}
	if b.err != nil {
		return nil, nil, b.err
	}
	return h, c, nil
}

// ---- fd ----

// fdOf : 연결 / 듣기 소켓의 복제 fd (close-on-exec 를 풂 = exec 뒤에도 열려 있음)
func fdOf(x interface{ File() (*os.File, error) }) (*os.File, error) {
	f, err := x.File()
	if err != nil {
		return nil, err
	}
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETFD, 0); e != 0 {
		f.Close()
		return nil, e
	}
	return f, nil
}

// ---- 옛 판 ----

// hoCtx : 판 올리기 동안 되돌릴 것
type hoCtx struct {
	hand     *feedHand
	lnFile   *os.File
	feedFile *os.File // 스트림 연결 복제. 여기 들고 있어야 exec 전에 GC (os.File finalizer) 가 fd 를 닫지 않음 (11-27 버그)
	httpOff  bool
	files    []string
}

// handover : SIGUSR2 (main 루프). exec 가 되면 돌아오지 않음. 돌아오면 그만둔 것 (exit = SIGTERM 이 와 있어 끝내야 함)
func (d *daemon) handover(lp *loopState) (exit bool) {
	t0 := time.Now()
	log.Printf("handover : start")
	exe, err := os.Executable()
	if err == nil {
		err = d.handoverCheck(exe)
	}
	if err == nil && d.snapshotting() {
		err = errors.New("receiving snapshot (retry after it ends)")
	}
	if err == nil {
		err = lp.waitMail(d)
	}
	ho := &hoCtx{}
	if err == nil {
		err = d.handoverPause(lp, ho)
	}
	if err == nil {
		err = d.handoverHTTP(ho)
	}
	if err == nil && d.dbw() != nil {
		if !d.dbw().flushWait(time.Minute) {
			err = errors.New("DB write queue not drained within 1 minute")
		}
	}
	if err == nil {
		err = d.handoverSave(ho, t0)
	}
	if err == nil {
		select {
		case s := <-lp.sig:
			d.handoverUndo(lp, ho)
			log.Printf("handover : aborted (%v received = exiting)", s)
			return true
		default:
		}
		args := handoverArgs(os.Args)
		log.Printf("handover : exec %s (prepared in %v)", exe, time.Since(t0).Round(time.Millisecond))
		err = syscall.Exec(exe, args, os.Environ())
		runtime.KeepAlive(ho) // exec 까지 복제 fd (lnFile / feedFile) 가 살아 있게
	}
	d.handoverUndo(lp, ho)
	d.mu.Lock()
	d.st.HandoverErr = err.Error()
	d.mu.Unlock()
	log.Printf("handover : aborted (%v), old version keeps running", err)
	return false
}

// handoverArgs : 지금 옵션 + -resume (이미 있으면 그대로)
func handoverArgs(a []string) []string {
	out := []string{a[0]}
	for _, x := range a[1:] {
		if x != "-resume" && x != "--resume" {
			out = append(out, x)
		}
	}
	return append(out, "-resume")
}

// handoverCheck : 새 실행 파일이 이 설정을 받아들이고 넘김 형식 판이 같은지
func (d *daemon) handoverCheck(exe string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "-c", d.confPath, "-handover-check").CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("new binary check failed : %v : %.300s", err, s)
	}
	if i := strings.LastIndexByte(s, '\n'); i >= 0 { // 마지막 줄 = 판 (앞은 설정 경고 로그일 수 있음)
		s = s[i+1:]
	}
	if s != "handover "+strconv.Itoa(handoverVersion) {
		return fmt.Errorf("handover format version differs (new %q, current %d) : use restart", s, handoverVersion)
	}
	return nil
}

func (d *daemon) snapshotting() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.Snapshot
}

// handoverPause : 스트림을 줄 경계에서 멈춤. 그때까지 온 줄은 처리
func (d *daemon) handoverPause(lp *loopState, ho *hoCtx) error {
	lp.ctl.pause <- struct{}{}
	timeout := time.After(handoverWait)
	for {
		select {
		case m := <-lp.feedCh:
			if m.hand != nil {
				ho.hand = m.hand
				return nil
			}
			d.feed(m)
		case <-timeout:
			return fmt.Errorf("could not stop the stream within %v", handoverWait) // 멈춤 요청은 남음 = 되돌릴 때 받음
		}
	}
}

// handoverHTTP : 듣기 소켓 복제 + 하던 요청만 마침 (복제가 열려 있어 소켓은 계속 들음 = 새 연결은 줄 섬)
func (d *daemon) handoverHTTP(ho *hoCtx) error {
	if d.httpLn == nil {
		return nil
	}
	tl, ok := d.httpLn.(*net.TCPListener)
	if !ok {
		return errors.New("HTTP listen socket is not TCP")
	}
	f, err := fdOf(tl)
	if err != nil {
		return err
	}
	ho.lnFile = f
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ho.httpOff = true
	d.httpSrv.Shutdown(ctx) // 시간이 넘으면 남은 요청은 exec 에서 끊김
	return nil
}

// handoverSave : 열린 건 + 이력 / 경로표 + 넘김 상태
func (d *daemon) handoverSave(ho *hoCtx, t0 time.Time) error {
	d.save()
	st := handoverState{Version: handoverVersion, Args: os.Args, FeedFD: -1, HTTPFD: -1, FeedAddr: d.cfg.FeedAddr, HTTPAddr: d.cfg.HTTPListen,
		RouterNames: map[string]string{}}
	if ho.hand != nil && ho.hand.conn != nil {
		tc, ok := ho.hand.conn.(*net.TCPConn)
		if !ok {
			return errors.New("stream connection is not TCP")
		}
		f, err := fdOf(tc)
		if err != nil {
			return err
		}
		ho.feedFile = f
		st.FeedFD, st.FeedRest = int(f.Fd()), ho.hand.rest
		// f 는 닫지 않음 (exec 뒤 새 판이 씀). 되돌리면 handoverUndo 가 닫음
	}
	if ho.lnFile != nil {
		st.HTTPFD = int(ho.lnFile.Fd())
	}
	d.mu.Lock()
	st.Stat, st.LastMin, st.HistHour = d.st, d.lastMin, d.histHour
	st.Blackholes = d.j.bh.Save()
	st.OwnerPaths = d.j.own.Save()
	st.AspaInvalid = d.aspaInv.Save()
	for a, n := range d.routerNames {
		st.RouterNames[a.String()] = n
	}
	bin := d.statePath("handover.bin")
	ho.files = append(ho.files, bin)
	t1 := time.Now()
	err := writeStateBin(bin, d.j.hist, d.cur)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("handover : saved history + route tables %v", time.Since(t1).Round(time.Millisecond))
	st.Time = time.Now()
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	js := d.statePath("handover.json")
	ho.files = append(ho.files, js)
	if err := os.WriteFile(js+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(js+".tmp", js)
}

// handoverUndo : 되돌림 (그만둘 때)
func (d *daemon) handoverUndo(lp *loopState, ho *hoCtx) {
	for _, f := range ho.files {
		os.Remove(f)
	}
	if ho.httpOff && ho.lnFile != nil {
		if ln, err := net.FileListener(ho.lnFile); err == nil {
			d.serveHTTP(ln)
		} else {
			log.Printf("handover : HTTP reopen failed : %v", err)
		}
	}
	if ho.lnFile != nil {
		ho.lnFile.Close()
	}
	if ho.feedFile != nil {
		ho.feedFile.Close()
	}
	if ho.hand != nil {
		lp.ctl.resume <- ho.hand
		return
	}
	select { // 멈춤 요청이 아직 안 쓰였으면 거둠
	case <-lp.ctl.pause:
	default:
	}
}

// ---- 새 판 ----

// loadHandover : -resume 때. 넘김 파일을 읽고 지움 (다음 재시작이 옛 것을 쓰지 않게). 없거나 틀리면 nil (평소 시작)
func loadHandover(stateDir string) (*handoverState, *History, *Cur) {
	js, bin := stateDir+"/handover.json", stateDir+"/handover.bin"
	defer os.Remove(js)
	defer os.Remove(bin)
	b, err := os.ReadFile(js)
	if err != nil {
		log.Printf("resume : %v (normal start)", err)
		return nil, nil, nil
	}
	var st handoverState
	if err := json.Unmarshal(b, &st); err != nil || st.Version != handoverVersion {
		log.Printf("resume : handover.json version %d / error %v (normal start)", st.Version, err)
		return nil, nil, nil
	}
	t0 := time.Now()
	h, c, err := readStateBin(bin)
	if err != nil {
		log.Printf("resume : %v (normal start)", err)
		closeFD(st.FeedFD)
		closeFD(st.HTTPFD)
		return nil, nil, nil
	}
	log.Printf("resume : read history %d prefixes + route table peers %d / routes %d %v", h.Len(), c.Peers(), c.Routes, time.Since(t0).Round(time.Millisecond))
	return &st, h, c
}

func closeFD(fd int) {
	if fd >= 0 {
		syscall.Close(fd)
	}
}

// sockKind : fd 가 TCP 소켓인지 + 듣기 소켓인지 (SO_ACCEPTCONN). 닫힌 fd / 소켓 아님 = ok false
func sockKind(fd int) (listening, ok bool) {
	if fd < 0 {
		return false, false
	}
	n, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil {
		return false, false
	}
	return n == 1, true
}

// inheritCheck : 넘겨받은 fd 가 맞는 종류인지 먼저 봄 (HTTP = 듣기 소켓, 스트림 = 듣기 아닌 소켓, 둘이 다름).
// 틀린 fd 는 -1 로 (닫지 않음 = 다른 것이 쓰는 번호일 수 있음) = 새로 엶 / 다시 붙음.
// 11-27 버그 : 옛 판에서 스트림 복제가 닫혀 번호만 넘어오면, HTTP 복제가 그 번호를 받고 스트림이 그것을 닫아 HTTP 가 죽었음
func inheritCheck(st *handoverState) {
	if st.HTTPFD >= 0 && st.HTTPFD == st.FeedFD {
		log.Printf("resume : HTTP / stream fd are the same (%d) : both opened fresh", st.HTTPFD)
		st.HTTPFD, st.FeedFD = -1, -1
		return
	}
	if l, ok := sockKind(st.HTTPFD); st.HTTPFD >= 0 && (!ok || !l) {
		log.Printf("resume : HTTP fd %d is not a listen socket (opening fresh)", st.HTTPFD)
		st.HTTPFD = -1
	}
	if l, ok := sockKind(st.FeedFD); st.FeedFD >= 0 && (!ok || l) {
		log.Printf("resume : stream fd %d is not a connected socket (reconnecting = from snapshot)", st.FeedFD)
		st.FeedFD = -1
	}
}

// inherit : 이어받은 HTTP 듣기 소켓 / 스트림 연결 (설정 주소가 바뀌었으면 닫고 새로)
func (d *daemon) inherit(st *handoverState) {
	inheritCheck(st) // 복제 (FileListener / FileConn) 전에 = 복제가 틀린 번호를 받지 않게
	if st.HTTPFD >= 0 {
		f := os.NewFile(uintptr(st.HTTPFD), "http")
		ln, err := net.FileListener(f)
		f.Close()
		switch {
		case err != nil:
			log.Printf("resume : HTTP socket : %v (opening fresh)", err)
		case st.HTTPAddr != d.cfg.HTTPListen:
			log.Printf("resume : http.listen changed (%s -> %s) : opening fresh", st.HTTPAddr, d.cfg.HTTPListen)
			ln.Close()
		default:
			d.httpLn = ln
		}
	}
	if st.FeedFD >= 0 {
		f := os.NewFile(uintptr(st.FeedFD), "feed")
		c, err := net.FileConn(f)
		f.Close()
		switch {
		case err != nil:
			log.Printf("resume : stream connection : %v (reconnecting = from snapshot)", err)
		case st.FeedAddr != d.cfg.FeedAddr:
			log.Printf("resume : feed.addr changed : reconnecting (from snapshot)")
			c.Close()
		default:
			d.inheritFeed = &feedHand{conn: c, rest: st.FeedRest}
		}
	}
}

// serveHTTP : 듣기 소켓으로 API / 화면
func (d *daemon) serveHTTP(ln net.Listener) {
	d.httpLn = ln
	d.httpSrv = &http.Server{Handler: d.apiHandler(), ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second}
	srv := d.httpSrv
	go func() {
		err := srv.Serve(ln)
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("API ended : %v", err)
		}
	}()
}
