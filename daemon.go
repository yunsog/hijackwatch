// SPDX-License-Identifier: Apache-2.0

package main

// daemon.go : 상주 모드 (옵션 없이 실행)
//
// main 루프 하나가 상태 (판정 표, 의심 건, 셈) 를 가짐. 다른 goroutine 은 받기만 하고 결과를 채널로 넘김 :
//   feed  : 봉수대 줄 스트림 (feed.go)
//   rpki  : 해태 변경분 (interval 마다, 기록 밖이면 전체) -> 변경분이면 main 이 반영, 전체면 새 표로 바꿔 끼움
//   irr   : IRR 덤프 (interval 마다) -> 새 표로 바꿔 끼움
// API (api.go) 는 mu 를 잡고 읽음. main 루프도 줄 묶음 하나를 처리하는 동안 mu 를 잡음.
// 시작 순서 : 설정 -> 감시 목록 -> 열린 건 (state) -> RPKI (해태, 안 되면 state 의 마지막 전체) -> IRR (받아 둔 파일) -> API -> feed.
// RPKI 가 없으면 feed 를 시작하지 않음 (RPKI 없이 판정하면 RPKI 근거의 건이 "정상" 으로 잘못 닫힘).

import (
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	saveEvery    = 5 * time.Minute // 열린 건 저장 간격 (11-23 운영 : 열린 건 수만 개 = 수십 MB)
	statEvery    = time.Minute     // 1 분 셈 기록
	watchEvery   = time.Minute     // 감시 목록 파일이 바뀌었는지 보는 간격
	mailEvery    = time.Minute     // 메일 모으기 간격
	histKeepDays = 90              // 이력 : 이만큼 (일) 안 본 origin 은 지움
	asnCheck     = time.Hour       // AS 이름 파일 나이를 보는 간격
	rpkiRetry    = time.Minute     // 시작 때 RPKI 를 못 받으면 다시 해 보는 간격
	histMax      = 200 << 20       // 기록 파일 (events.log) 이 이만큼 크면 .1 로 돌림
	bmpTime      = "2006-01-02 15:04:05.000000"
)

// daemonStat : 상태 (API /api/status 로 보임)
type daemonStat struct {
	Started        time.Time `json:"started"`
	FeedUp         bool      `json:"feed_up"`
	FeedSince      time.Time `json:"feed_since"`
	FeedErr        string    `json:"feed_err,omitempty"`
	Reconnects     int       `json:"reconnects"`
	Snapshot       bool      `json:"snapshot"` // 스냅숏 받는 중
	SnapshotLines  int64     `json:"snapshot_lines"`
	SnapshotStart  time.Time `json:"snapshot_start"`
	SnapshotEnd    time.Time `json:"snapshot_end"`
	SnapshotClosed int       `json:"snapshot_closed"` // 지난 스냅숏 끝에서 닫은 건
	Lines          int64     `json:"lines"`
	Adds           int64     `json:"adds"`
	Dels           int64     `json:"dels"`
	PeerLines      int64     `json:"peer_lines"`
	RouterLines    int64     `json:"router_lines"`
	Bad            int64     `json:"bad"`             // 해석 실패 / 모르는 줄 / panic
	Defaults       int64     `json:"defaults"`        // 버린 default route (0.0.0.0/0, ::/0) 줄
	Blackholes     int       `json:"blackholes"`      // 지금 블랙홀로 받은 경로 (router, peer, prefix) 수 (blackhole.go)
	BlackholeKeys  int       `json:"blackhole_keys"`  // 그 서로 다른 (prefix, origin) 수
	BlackholeOver  int       `json:"blackhole_over"`  // 상한 때문에 못 넣은 수
	BlackholeShut  int64     `json:"blackhole_close"` // 다른 peer 의 블랙홀 경로 때문에 닫은 건 (재시작 / 판 올리기 뒤부터)
	OwnerPaths     int       `json:"owner_paths"`     // 지금 감시 대역 주인 AS 를 거쳐 받은 경로 (router, peer, prefix) 수 (11-28)
	OwnerKeys      int       `json:"owner_keys"`      // 그 서로 다른 (prefix, origin) 수
	OwnerOver      int       `json:"owner_over"`      // 상한 때문에 못 넣은 수
	OwnerShut      int64     `json:"owner_close"`     // 다른 peer 의 주인 경유 경로 때문에 닫은 건 (재시작 / 판 올리기 뒤부터)
	Long           int64     `json:"long"`            // 너무 길어 버린 줄
	Opened         int64     `json:"opened"`
	Closed         int64     `json:"closed"`
	RPKISession    string    `json:"rpki_session"`
	RPKISerial     int64     `json:"rpki_serial"`
	RPKIOK         time.Time `json:"rpki_ok"`
	RPKIErr        string    `json:"rpki_err,omitempty"`
	IRROK          time.Time `json:"irr_ok"`
	IRRErr         string    `json:"irr_err,omitempty"`
	WatchOK        time.Time `json:"watch_ok"`
	WatchErr       string    `json:"watch_err,omitempty"`
	Mails          int64     `json:"mails"` // 보낸 (enable = false 면 mail.log 에 남긴) 통 수
	MailErr        string    `json:"mail_err,omitempty"`
	DBErr          string    `json:"db_start_err,omitempty"`  // DB 접속 실패 (DB 없이 돎, main 이 1 분마다 다시 접속)
	Upgraded       time.Time `json:"upgraded,omitzero"`       // 마지막 판 올리기 (이어받은 시각)
	Upgrades       int       `json:"upgrades,omitempty"`      // 판 올리기 수 (이 시작 뒤)
	UpgradePause   float64   `json:"upgrade_pause,omitempty"` // 마지막 판 올리기의 멈춤 (초 : 옛 판 exec ~ 새 판 이어 읽기)
	HandoverErr    string    `json:"handover_err,omitempty"`  // 마지막으로 그만둔 판 올리기의 까닭
	JudgeLast      judgeTime `json:"judge_last,omitzero"`     // 판정 시간 : 지난 시 (시가 바뀔 때)
	JudgeNow       judgeTime `json:"judge_now,omitzero"`      // 판정 시간 : 이번 시 지금까지 (보일 때 셈)
}

// judgeTime : 경로 하나 판정에 걸린 평균 시간 (µs, 표본 = 경로 profEvery 개 중 하나). 단계 = 중요도 순 (docs/score.md)
type judgeTime struct {
	Hour  string  `json:"hour"`     // 어느 시
	N     int64   `json:"samples"`  // 잰 경로 수
	Total float64 `json:"total_us"` // 넷 합
	REG   float64 `json:"reg_us"`
	BGP   float64 `json:"bgp_us"` // 덮는 prefix 이력 찾기 (hist.go Cover)
	RPKI  float64 `json:"rpki_us"`
	IRR   float64 `json:"irr_us"`
}

// judgeTimeOf : 표본 합 -> 평균 (표본 없으면 빈 값)
func judgeTimeOf(p judgeProf, hour uint32) judgeTime {
	if p.N == 0 {
		return judgeTime{}
	}
	us := func(i int) float64 { return float64(p.NS[i]) / float64(p.N) / 1000 }
	t := judgeTime{Hour: hourStr(hour), N: p.N, REG: us(profREG), BGP: us(profBGP), RPKI: us(profRPKI), IRR: us(profIRR)}
	t.Total = t.REG + t.BGP + t.RPKI + t.IRR
	return t
}

// statNow : 보일 상태 (d.mu 안에서). 이번 시 판정 시간을 채움
func (d *daemon) statNow() daemonStat {
	st := d.st
	st.JudgeNow = judgeTimeOf(d.j.prof, d.hour)
	if d.j.bh != nil {
		st.Blackholes, st.BlackholeKeys = d.j.bh.Len()
		st.BlackholeOver = d.j.bh.Over
	}
	if d.j.own != nil {
		st.OwnerPaths, st.OwnerKeys = d.j.own.Len()
		st.OwnerOver = d.j.own.Over
	}
	return st
}

type daemon struct {
	mu       sync.Mutex
	cfg      *Config
	j        *Judge
	cur      *Cur // 지금 경로표 요약 (이력의 Held)
	es       *Events
	st       daemonStat
	buf      []string
	hist     *os.File
	watchMod time.Time
	lastMin  daemonStat // 1 분 셈의 직전 값

	routerNames map[netip.Addr]string    // router init 의 sysName (메일에 씀)
	dbp         atomic.Pointer[dbWriter] // 의심 건 이력 DB (nil = 안 씀). 시작 뒤 다시 접속되면 main 이 넣음 -> 웹 goroutine 도 d.dbw()() 로 읽음
	dbRetry     bool                     // 시작 때 접속 실패 = main 이 1 분마다 다시 접속 (main 만)
	dbBusy      bool                     // 다시 접속 중 (main 만)
	asn         *ASNames                 // AS 이름 (통째로 바꿈, mu 안에서 읽고 씀)
	watchSum    uint64                   // 감시 목록 (DB) 내용 요약
	watchBusy   bool                     // DB 다시 읽기 중 (main 만)
	watchAgain  bool                     // 읽는 중에 또 요청됨
	watchKick   chan struct{}            // 화면에서 목록을 바꿈 -> 바로 다시 읽기
	confPath    string                   // 설정 파일 (판 올리기 확인)
	httpLn      net.Listener             // HTTP 듣기 소켓 (판 올리기로 넘김)
	httpSrv     *http.Server
	inheritFeed *feedHand      // 판 올리기로 이어받은 스트림 연결 (loop 가 씀)
	resume      *handoverState // 판 올리기로 시작 (start 가 씀)
	resumeHist  *History
	resumeCur   *Cur
	hour        uint32        // 지금 시 (유닉스 시, 1 분마다 고침)
	histHour    uint32        // 이력을 마지막으로 센 / 저장한 시
	oldInv      oldInvList    // 오래된 RPKI Invalid 목록 (oldinv.go, 시마다)
	aspaInv     *AspaInvalids // 지금 ASPA Invalid 인 경로 (aspainv.go, 12-03)
	rescored    bool          // backfillScores 를 했는지 (시작 / 판 올리기마다 한 번)
	tl          tlCache       // 발생 추이 그래프 셈 (webtime.go, 60 초)

	// 로그인 (auth.go / authdb.go, [auth] enable)
	sessKey   []byte                     // 쿠키 서명 키 (state/session.key)
	accts     atomic.Pointer[accountSet] // 계정 표 (60 초마다 통째로 바꿈, nil = 아직 못 읽음)
	acctTable atomic.Bool                // 계정 표를 만들었는지 (CREATE TABLE IF NOT EXISTS 한 번)
	loginFail ipFails                    // 주소마다 로그인 실패 (weblogin.go)
}

// rpkiResult / irrResult : 받는 goroutine -> main
type rpkiResult struct {
	delta *jsonDelta // 변경분 (main 이 반영)
	full  *RPKI      // 전체 (새 표)
	err   error
}

type irrResult struct {
	x    *IRR
	errs []error
}

// runDaemon : 상주 모드
func runDaemon(confPath string, resume bool) error {
	cfg, err := LoadConfig(confPath)
	if err != nil {
		return err
	}
	if cfg.FeedAddr == "" || cfg.StateDir == "" {
		return fmt.Errorf("daemon mode needs config [feed] addr and [state] dir")
	}
	syscall.Umask(0o027) // 상태 / 기록 파일은 다른 계정이 못 읽음 (notify.log 에 제3자 메일 주소 / 본문)
	if err := os.MkdirAll(cfg.StateDir, 0o750); err != nil {
		return err
	}
	tightenState(cfg.StateDir)
	d := &daemon{cfg: cfg, confPath: confPath, buf: make([]string, 0, maxFields), routerNames: map[netip.Addr]string{}, watchKick: make(chan struct{}, 1)}
	d.st.Started = time.Now()
	if resume { // 판 올리기 (handover.go) 로 시작
		d.resume, d.resumeHist, d.resumeCur = loadHandover(cfg.StateDir)
	}
	if err := d.start(); err != nil {
		return err
	}
	return d.loop()
}

// start : 감시 목록, 열린 건, RPKI, IRR, 기록 파일, API
func (d *daemon) start() error {
	w, from, err := initialWatch(d.cfg) // DB 를 쓰면 DB 사본 (곧 DB 로 바꿈), 아니면 파일
	if err != nil {
		return err
	}
	nr, nw := w.Counts()
	log.Printf("watch list (start) = %s : reg %d / white %d", from, nr, nw)
	d.j = &Judge{cfg: d.cfg, watch: w, bh: NewBlackholes(), own: NewBlackholes(), live: true}
	d.aspaInv = NewAspaInvalids()
	d.st.WatchOK = time.Now()
	if fi, err := os.Stat(d.cfg.WatchFile); err == nil {
		d.watchMod = fi.ModTime()
	}
	es, bad, err := LoadEvents(d.statePath("events.json"))
	if err != nil {
		return err
	}
	log.Printf("read %d open cases (bad lines %d)", es.Len(), bad)
	d.es = es
	d.es.MinLevel = d.cfg.EventLevel
	d.es.OnOpen, d.es.OnClose = d.onOpen, d.onClose
	if d.hist, err = os.OpenFile(d.statePath("events.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return err
	}
	d.hour = hourOf(time.Now())
	if ho := d.resume; ho != nil { // 판 올리기 : 이력 / 경로표 / 셈 / 라우터 이름을 그대로
		h := d.resumeHist
		h.Forget = uint32(d.cfg.ForgetHours)
		d.j.hist, d.histHour, d.cur = h, ho.HistHour, d.resumeCur
		d.resumeHist, d.resumeCur = nil, nil
		started := d.st.Started
		d.st, d.lastMin = ho.Stat, ho.LastMin
		if d.st.Started.IsZero() {
			d.st.Started = started
		}
		d.st.HandoverErr = ""
		for a, n := range ho.RouterNames {
			if x, err := netip.ParseAddr(a); err == nil {
				d.routerNames[x] = n
			}
		}
		if len(ho.Blackholes) > 0 {
			log.Printf("resume : read %d blackhole routes", d.j.bh.Load(ho.Blackholes))
		}
		if len(ho.OwnerPaths) > 0 {
			log.Printf("resume : read %d via-owner routes", d.j.own.Load(ho.OwnerPaths))
		}
		if len(ho.AspaInvalid) > 0 {
			log.Printf("resume : read %d ASPA invalid routes", d.aspaInv.Load(ho.AspaInvalid))
		}
		d.inherit(ho)
		d.j.held = !d.st.Snapshot // 판 올리기는 스냅숏 중에는 안 함 = 이어 받은 Held 가 맞음
	} else {
		h, hbad, err := LoadHistory(d.statePath("hist.tsv.gz"), d.hour)
		if err != nil {
			return err
		}
		h.Forget = uint32(d.cfg.ForgetHours)
		d.j.hist, d.histHour = h, d.hour
		d.cur = NewCur(h)
		log.Printf("read history of %d prefixes (bad lines %d, since %s)", h.Len(), hbad, hourStr(h.Since))
	}
	d.j.rpki = d.firstRPKI()
	d.j.setProviders()
	log.Printf("ASPA downstream neighbors : %s (from ASPA of AS%d : %v)", d.j.provList(), d.cfg.LocalAS, d.cfg.ASPAFromASPA)
	d.st.RPKISession, d.st.RPKISerial, d.st.RPKIOK = d.j.rpki.Session, d.j.rpki.Serial, time.Now()
	if d.cfg.IRRDir != "" && len(d.cfg.IRRSources) > 0 {
		d.j.irr = loadIRRLog(d.cfg)
		d.st.IRROK = time.Now()
	}
	d.startDB() // 열린 건 / 번호를 읽은 뒤, feed 전
	if d.dbw() != nil {
		d.startWatchDB()
	}
	names, err := LoadASNames(d.statePath("asn.txt"))
	if err != nil {
		log.Printf("AS names : %v", err)
	}
	d.asn = names
	log.Printf("AS names : %d", names.Len())
	if err := d.startAuth(); err != nil { // DB 를 연 뒤 (계정 표), HTTP 전
		return err
	}
	if d.cfg.HTTPListen != "" {
		ln := d.httpLn
		if ln == nil {
			if ln, err = net.Listen("tcp", d.cfg.HTTPListen); err != nil {
				return err
			}
		}
		d.serveHTTP(ln)
		log.Printf("API %s", d.cfg.HTTPListen)
	} else if d.httpLn != nil {
		d.httpLn.Close()
		d.httpLn = nil
	}
	if ho := d.resume; ho != nil {
		d.st.Upgraded, d.st.Upgrades = time.Now(), d.st.Upgrades+1
		d.st.UpgradePause = time.Since(ho.Time).Seconds()
		log.Printf("handover : resumed (paused %.1f s, stream %v)", d.st.UpgradePause, d.inheritFeed != nil)
		d.resume = nil
	}
	return nil
}

func (d *daemon) statePath(name string) string { return filepath.Join(d.cfg.StateDir, name) }

// firstRPKI : 해태에서 전체를 받아 state 에 남기고 읽음. 안 되면 state 의 마지막 전체, 그것도 없으면 될 때까지 다시
func (d *daemon) firstRPKI() *RPKI {
	file := d.statePath("rpki.json")
	for {
		err := saveURL(d.cfg.RPKIURL, file)
		if err != nil {
			log.Printf("RPKI fetch failed : %v", err)
		}
		k, lerr := loadRPKI("", file)
		if lerr == nil {
			from := "Haetae"
			if err != nil {
				from = "last full copy in state"
			}
			nv, na := k.Counts()
			log.Printf("RPKI session %s serial %d : VRP %d, ASPA %d (%s)", k.Session, k.Serial, nv, na, from)
			return k
		}
		log.Printf("no RPKI (%v) : retry in %v", lerr, rpkiRetry)
		time.Sleep(rpkiRetry)
	}
}

// saveURL : 주소를 파일로 (.tmp 뒤 이름 바꾸기, 크기 상한)
func saveURL(url, file string) error {
	if url == "" {
		return fmt.Errorf("config rpki.url missing")
	}
	cl := &http.Client{Timeout: rpkiTimeout}
	resp, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s : %s", url, resp.Status)
	}
	tmp := file + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, rpkiMaxBody))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, file)
}

// loopState : main 루프의 채널 (판 올리기가 같이 씀)
type loopState struct {
	feedCh   chan feedMsg
	mailCh   chan mailResult
	sig      chan os.Signal // SIGTERM / SIGINT
	ctl      *feedCtl
	mailBusy bool
}

// waitMail : 메일을 보내는 중이면 끝날 때까지 (판 올리기 : exec 가 보내기를 끊지 않게)
func (lp *loopState) waitMail(d *daemon) error {
	timeout := time.After(handoverWait)
	for lp.mailBusy {
		select {
		case r := <-lp.mailCh:
			if r.job.to == nil {
				lp.mailBusy = false
			} else {
				d.markMailed(r)
			}
		case <-timeout:
			return fmt.Errorf("mail sending did not finish within %v", handoverWait)
		}
	}
	return nil
}

// loop : main 루프
func (d *daemon) loop() error {
	stop := make(chan struct{})
	lp := &loopState{feedCh: make(chan feedMsg, 64), mailCh: make(chan mailResult, 16), sig: make(chan os.Signal, 1), ctl: newFeedCtl()}
	rpkiCh := make(chan rpkiResult, 1)
	irrCh := make(chan irrResult, 1)
	signal.Notify(lp.sig, syscall.SIGTERM, syscall.SIGINT)
	usr2 := make(chan os.Signal, 1)
	signal.Notify(usr2, syscall.SIGUSR2, syscall.SIGHUP) // SIGHUP = systemctl reload : 설정 다시 읽기도 같은 넘김 (새 판이 설정을 처음부터 읽고, 틀리면 옛 판 그대로)
	go runFeed(d.cfg.FeedAddr, d.cfg.FeedViews, lp.feedCh, stop, lp.ctl, d.inheritFeed)
	d.inheritFeed = nil

	saveT, statT, watchT, mailT := time.NewTicker(saveEvery), time.NewTicker(statEvery), time.NewTicker(watchEvery), time.NewTicker(mailEvery)
	rpkiT, irrT, asnT := time.NewTicker(d.cfg.RPKIInterval), time.NewTicker(d.cfg.IRRInterval), time.NewTicker(asnCheck)
	rpkiBusy := false
	irrBusy := false
	if d.j.irr != nil {
		if d.j.irr.Len() == 0 {
			irrBusy = d.fetchIRR(irrCh) // 시작 때 받아 둔 덤프가 없으면 바로
		}
	}
	asnCh, watchCh := make(chan asnResult, 1), make(chan watchResult, 1)
	dbCh := make(chan dbOpenResult, 1)
	asnBusy := d.maybeFetchASN(asnCh)
	quit := func(s os.Signal) error {
		log.Printf("%v : exiting", s)
		close(stop)
		d.save()
		d.saveHist()
		if d.dbw() != nil {
			d.dbw().close()
		}
		return nil
	}
	for {
		select {
		case m := <-lp.feedCh:
			if m.hand != nil { // 그만둔 판 올리기의 늦은 멈춤 = 바로 이어 읽음
				lp.ctl.resume <- m.hand
				continue
			}
			d.feed(m)
		case <-usr2:
			if d.handover(lp) {
				return quit(syscall.SIGTERM)
			}
		case <-rpkiT.C:
			if !rpkiBusy {
				rpkiBusy = true
				go fetchRPKI(d.cfg.RPKIURL, d.j.rpki.Session, d.j.rpki.Serial, rpkiCh)
			}
		case r := <-rpkiCh:
			rpkiBusy = false
			d.applyRPKI(r)
		case <-irrT.C:
			if !irrBusy {
				irrBusy = d.fetchIRR(irrCh)
			}
		case <-asnT.C:
			if !asnBusy {
				asnBusy = d.maybeFetchASN(asnCh)
			}
		case r := <-asnCh:
			asnBusy = false
			d.applyASN(r)
		case <-d.watchKick:
			if d.dbw() != nil {
				d.startWatchReload(watchCh)
			}
		case r := <-watchCh:
			d.applyWatchDB(r, watchCh)
		case r := <-irrCh:
			irrBusy = false
			d.applyIRR(r)
		case <-watchT.C:
			if d.dbw() != nil {
				d.startWatchReload(watchCh)
			} else {
				d.reloadWatch()
			}
		case <-mailT.C:
			if !lp.mailBusy && d.mailReady() {
				lp.mailBusy = d.doMail(lp.mailCh)
			}
			if d.mailReady() {
				d.doSummary(time.Now())
			}
		case r := <-lp.mailCh:
			if r.job.to == nil { // 보내기 goroutine 끝
				lp.mailBusy = false
			} else {
				d.markMailed(r)
			}
		case <-saveT.C:
			d.save()
			if d.dbw() != nil && d.dbw().needSync.Swap(false) {
				d.dbSync()
			}
		case r := <-dbCh:
			d.applyDB(r)
		case <-statT.C:
			d.retryDB(dbCh)
			d.logStat()
			d.hourlyHist()
			d.backfillScores()
			d.rejudgeGone()
		case s := <-lp.sig:
			return quit(s)
		}
	}
}

// feed : feed goroutine 의 알림 하나
func (d *daemon) feed(m feedMsg) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case m.up != "":
		d.st.FeedUp, d.st.FeedSince, d.st.FeedErr = true, time.Now(), ""
		log.Printf("feed : connected to %s", m.up)
	case m.err != nil:
		if d.st.FeedUp {
			d.st.Reconnects++
		}
		d.st.FeedUp, d.st.FeedErr = false, m.err.Error()
		log.Printf("feed : disconnected (%v)", m.err)
	default:
		d.st.Long += int64(m.long)
		for _, l := range m.lines {
			d.line(l)
		}
	}
}

// line : 줄 하나 (panic 은 그 줄만 버림)
func (d *daemon) line(l string) {
	defer func() {
		if e := recover(); e != nil {
			d.st.Bad++
			log.Printf("line handling panic : %v : %.200s", e, l)
		}
	}()
	d.st.Lines++
	topic, rest, _ := strings.Cut(l, "\t")
	if d.st.Snapshot && topic != "stream" { // 봉수대 snapshot_end 의 수 = router / peer / 경로 줄
		d.st.SnapshotLines++
	}
	switch topic {
	case "openbmp.parsed.unicast_prefix":
		d.route(rest)
	case "openbmp.parsed.peer":
		d.peer(rest)
	case "openbmp.parsed.router":
		d.router(rest)
	case "stream":
		d.control(rest)
	default:
		d.st.Bad++
	}
}

// route : unicast_prefix 줄
func (d *daemon) route(rest string) {
	r, err := ParseRoute(rest, d.buf)
	if err != nil {
		d.st.Bad++
		return
	}
	if r.Prefix.Bits() == 0 { // default route (0.0.0.0/0, ::/0) 는 버림 = 판정 / 이력 / 경로표에 안 넣음 (11-27 사용자). 옛 판이 넣어 둔 것은 지움
		d.st.Defaults++
		d.es.Withdraw(&r)
		d.cur.Del(r.Router, r.PeerIP, r.Prefix)
		d.j.bh.Del(r.Router, r.PeerIP, r.Prefix)
		d.j.own.Del(r.Router, r.PeerIP, r.Prefix)
		d.aspaInv.Del(r.Router, r.PeerIP, r.Prefix)
		return
	}
	if !r.Add {
		d.st.Dels++
		d.es.Withdraw(&r)
		d.cur.Del(r.Router, r.PeerIP, r.Prefix)
		d.j.bh.Del(r.Router, r.PeerIP, r.Prefix)
		d.j.own.Del(r.Router, r.PeerIP, r.Prefix)
		d.aspaInv.Del(r.Router, r.PeerIP, r.Prefix)
		return
	}
	d.st.Adds++
	d.blackhole(&r)
	d.j.prof.On = d.st.Adds%profEvery == 0 // 판정 시간 표본
	v := d.j.Check(&r)
	d.ownerPath(&r, &v)
	d.aspaRoute(&r, &v)
	d.es.Route(&r, &v)
	d.hold(&r, v.Kind == JudgeDone)
}

// aspaRoute : ASPA Invalid 경로 표를 고침 (aspainv.go). 근거 글은 Invalid 일 때만 만듦
func (d *daemon) aspaRoute(r *Route, v *Verdict) {
	if v.Kind != JudgeDone || v.ASPA != AspaInvalid {
		d.aspaInv.Del(r.Router, r.PeerIP, r.Prefix)
		return
	}
	res := d.j.rpki.ValidatePath(r.Path, d.j.provs)
	d.aspaInv.Set(r.Router, r.PeerIP, r.Prefix, r.Origin, r.Path, d.j.rpki.aspaText(r.Path, res), time.Now())
}

// ownerPath : 주인 경유 경로 표를 고침 (판정 뒤 = 이번 경로의 판정은 이 peer 의 옛 경로를 빼고 봄, Blackholes.HasOther).
// (prefix, origin) 이 처음 주인을 거쳐 오면 다른 peer 에서 주인 없이 받아 열려 있던 같은 (prefix, origin) 건도 닫음 (11-28 사용자).
// 주인 경유 경로가 모두 없어지면 그 뒤 오는 update 부터 다시 판정 (이미 받아 둔 경로는 그 peer 가 다시 보낼 때)
func (d *daemon) ownerPath(r *Route, v *Verdict) {
	if v.Kind != JudgeDone || v.ViaOwner == 0 {
		d.j.own.Del(r.Router, r.PeerIP, r.Prefix)
		return
	}
	if !d.j.own.Add(r.Router, r.PeerIP, r.Prefix, r.Origin) {
		return
	}
	why := "owner:" + strconv.FormatUint(uint64(v.ViaOwner), 10)
	for k := range d.cur.peers { // blackhole 과 같이 경로를 가진 peer 마다 찾아봄
		if e := d.es.Get(evKey{r.Prefix, k.Router, k.Peer}); e != nil && e.Origin == r.Origin {
			d.es.close(e, r.Time, why)
			d.st.OwnerShut++
		}
	}
}

// blackhole : 블랙홀 경로 표를 고침 (판정 전 = 이번 경로가 블랙홀이면 판정이 바로 닫음).
// (prefix, origin) 이 처음 블랙홀이 되면 다른 peer 에서 community 없이 받아 열려 있던 같은 (prefix, origin) 건도 닫음 (11-28 사용자)
func (d *daemon) blackhole(r *Route) {
	if !d.j.isBlackhole(r.Comms) {
		d.j.bh.Del(r.Router, r.PeerIP, r.Prefix)
		return
	}
	if !d.j.bh.Add(r.Router, r.PeerIP, r.Prefix, r.Origin) {
		return
	}
	for k := range d.cur.peers { // 열린 건 열쇠 = (prefix, router, peer) : 경로를 가진 peer 마다 찾아봄 (peer 수만큼)
		if e := d.es.Get(evKey{r.Prefix, k.Router, k.Peer}); e != nil && e.Origin == r.Origin {
			d.es.close(e, r.Time, "blackhole")
			d.st.BlackholeShut++
		}
	}
}

// hold : 이력 + 지금 경로표. 판정한 경로만 (블랙홀 / 건너뛴 내부 경로는 그 peer 의 옛 경로가 없어진 것으로).
// 판정 뒤에 = 이번 경로는 이번 판정의 과거 BGP 근거에 안 들어감
func (d *daemon) hold(r *Route, judged bool) {
	if judged {
		if id, slot, ok := d.j.hist.See(r.Prefix, r.Origin, d.hour); ok {
			d.cur.Add(r.Router, r.PeerIP, id, slot)
			return
		}
	}
	d.cur.Del(r.Router, r.PeerIP, r.Prefix)
}

// peer : peer 줄 (down = 그 router + peer 의 열린 건 닫음)
func (d *daemon) peer(rest string) {
	d.st.PeerLines++
	e, err := ParsePeer(rest, d.buf)
	if err != nil {
		d.st.Bad++
		return
	}
	if e.Up {
		return
	}
	nr := d.cur.PeerDown(e.Router, e.PeerIP)
	d.j.bh.PeerDown(e.Router, e.PeerIP)
	d.j.own.PeerDown(e.Router, e.PeerIP)
	d.aspaInv.PeerDown(e.Router, e.PeerIP)
	if n := d.es.PeerDown(e.Router, e.PeerIP, e.Time); n > 0 {
		log.Printf("peer down %v %v AS%d : closed %d open cases (routes %d)", e.Router, e.PeerIP, e.PeerAS, n, nr)
	}
}

// router : router 줄 (term = 그 router 의 열린 건 닫음)
func (d *daemon) router(rest string) {
	d.st.RouterLines++
	e, err := ParseRouter(rest, d.buf)
	if err != nil {
		d.st.Bad++
		return
	}
	if e.Init {
		if e.Name != "" {
			d.routerNames[e.Router] = e.Name
		}
	} else {
		nr := d.cur.RouterDown(e.Router)
		d.j.bh.PeerDown(e.Router, netip.Addr{})
		d.j.own.PeerDown(e.Router, netip.Addr{})
		d.aspaInv.PeerDown(e.Router, netip.Addr{})
		n := d.es.RouterDown(e.Router, e.Time)
		log.Printf("router term %v %s : closed %d open cases (routes %d)", e.Router, e.Name, n, nr)
	}
}

// control : stream 줄 (hello / snapshot_end / keepalive / error)
func (d *daemon) control(rest string) {
	f := strings.Split(rest, "\t")
	switch f[0] {
	case "hello": // 새 연결 : 스냅숏 시작 (지금 경로표는 스냅숏으로 처음부터)
		d.es.MarkAll()
		d.cur.Reset()
		d.j.bh.Reset()
		d.j.own.Reset()
		d.aspaInv.Reset()
		d.j.held = false // Held 를 스냅숏으로 다시 셈 (그동안 "이전 origin 사라짐" 판정 안 함)
		d.st.Snapshot, d.st.SnapshotLines, d.st.SnapshotStart = true, 0, time.Now()
		log.Printf("feed : %s (snapshot start, open cases %d)", rest, d.es.Len())
	case "snapshot_end":
		n := d.es.SweepUnseen(time.Now().UTC().Format(bmpTime))
		d.st.Snapshot, d.st.SnapshotEnd, d.st.SnapshotClosed = false, time.Now(), n
		d.j.held = true
		d.j.hist.GoneAll() // 스냅숏 동안 연 건을 다음 분에 모두 다시 판정 (이전 origin 사라짐, rejudgeGone)
		log.Printf("feed : snapshot end (Bongsudae %s lines, received %d lines, %.0f s), closed %d not seen again, open cases %d",
			strings.Join(f[1:], " "), d.st.SnapshotLines, time.Since(d.st.SnapshotStart).Seconds(), n, d.es.Len())
	case "keepalive":
	case "error":
		log.Printf("feed : Bongsudae error line : %s", rest)
	default:
		d.st.Bad++
	}
}

// onOpen / onClose : 의심 건이 열리고 닫힐 때 (기록 파일 한 줄). mu 를 잡은 채로 불림
func (d *daemon) onOpen(e *Event) {
	d.st.Opened++
	d.writeHist("open", e)
	d.dbAdd(e)
}

func (d *daemon) onClose(e *Event) {
	d.st.Closed++
	d.writeHist("close", e)
	d.dbAdd(e)
}

// writeHist : events.log 에 {"t":"open|close", 건} 한 줄. 커지면 .1 로 돌림
func (d *daemon) writeHist(t string, e *Event) {
	b, err := jsonLine(t, e)
	if err != nil {
		return
	}
	if fi, err := d.hist.Stat(); err == nil && fi.Size() > histMax {
		d.hist.Close()
		p := d.statePath("events.log")
		os.Rename(p, p+".1")
		if d.hist, err = os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
			log.Printf("log file : %v", err)
			return
		}
	}
	d.hist.Write(b)
}

// fetchRPKI : 해태 변경분 (기록 밖이면 전체 -> 여기서 새 표까지 만듦)
func fetchRPKI(url, session string, serial int64, out chan<- rpkiResult) {
	d, err := fetchJSONDelta(url, &RPKI{Session: session, Serial: serial})
	if err != nil {
		out <- rpkiResult{err: err}
		return
	}
	if d.Reset {
		k, err := newRPKI(d)
		out <- rpkiResult{full: k, err: err}
		return
	}
	out <- rpkiResult{delta: d}
}

// applyRPKI : 받은 것을 반영
func (d *daemon) applyRPKI(r rpkiResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.err != nil:
		d.st.RPKIErr = r.err.Error()
		log.Printf("RPKI fetch failed (keeping current table) : %v", r.err)
		return
	case r.full != nil:
		nv, _ := r.full.Counts()
		old, _ := d.j.rpki.Counts()
		if float64(nv) < float64(old)*(1-maxWithdrawRatio) {
			d.st.RPKIErr = fmt.Sprintf("new full VRP %d < current %d (min %.0f%%)", nv, old, (1-maxWithdrawRatio)*100)
			log.Printf("RPKI : %s : not replaced", d.st.RPKIErr)
			return
		}
		d.j.rpki = r.full
		log.Printf("RPKI : full reload (session %s serial %d, VRP %d)", r.full.Session, r.full.Serial, nv)
	default:
		if _, err := d.j.rpki.Update(r.delta); err != nil {
			d.st.RPKIErr = err.Error()
			log.Printf("RPKI delta not applied : %v", err)
			return
		}
	}
	d.st.RPKISession, d.st.RPKISerial, d.st.RPKIOK, d.st.RPKIErr = d.j.rpki.Session, d.j.rpki.Serial, time.Now(), ""
	if d.j.setProviders() {
		log.Printf("ASPA downstream neighbors changed : %s", d.j.provList())
	}
	if n := d.aspaInv.Recheck(d.j.rpki, d.j.provs); n > 0 { // ASPA 가 바뀌어 Invalid 가 아니게 된 경로
		log.Printf("ASPA invalid : %d no longer invalid after RPKI update", n)
	}
}

// fetchIRR : [irr] interval 마다 덤프를 모두 받고 다시 읽기 시작 (goroutine). 시작했으면 true
func (d *daemon) fetchIRR(out chan<- irrResult) bool {
	if d.cfg.IRRDir == "" || len(d.cfg.IRRSources) == 0 {
		return false
	}
	go func(cfg *Config) {
		errs := FetchIRR(cfg.IRRDir, cfg.IRRSources, func(f string, a ...any) { log.Printf(f, a...) })
		x, lerrs := LoadIRR(cfg.IRRDir, cfg.IRRSources)
		out <- irrResult{x: x, errs: append(errs, lerrs...)}
	}(d.cfg)
	return true
}

// applyIRR : 새 IRR 표로 바꿔 끼움 (route 가 직전의 절반도 안 되면 바꾸지 않음)
func (d *daemon) applyIRR(r irrResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range r.errs {
		log.Printf("IRR : %v", e)
	}
	n := r.x.Len()
	if d.j.irr != nil {
		if old := d.j.irr.Len(); float64(n) < float64(old)*irrShrinkRatio {
			d.st.IRRErr = fmt.Sprintf("new route %d < half of current %d", n, old)
			log.Printf("IRR : %s : not replaced", d.st.IRRErr)
			return
		}
	}
	d.j.irr = r.x
	d.st.IRROK, d.st.IRRErr = time.Now(), ""
	if len(r.errs) > 0 {
		d.st.IRRErr = fmt.Sprintf("%d dumps failed (using previous files)", len(r.errs))
	}
	log.Printf("IRR : new table (route + route6 %d)", n)
}

// reloadWatch : 감시 목록 파일이 바뀌었으면 다시 읽음 (틀리면 직전 목록 그대로)
func (d *daemon) reloadWatch() {
	fi, err := os.Stat(d.cfg.WatchFile)
	if err != nil || fi.ModTime().Equal(d.watchMod) {
		return
	}
	w, err := LoadWatch(d.cfg.WatchFile)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.watchMod = fi.ModTime()
	if err != nil {
		d.st.WatchErr = err.Error()
		log.Printf("watch list reload failed (keeping previous list) : %v", err)
		return
	}
	d.j.watch, d.st.WatchOK, d.st.WatchErr = w, time.Now(), ""
	nr, nw := w.Counts()
	log.Printf("watch list reloaded : reg %d / white %d", nr, nw)
}

// mailReady : 메일을 모아도 되는지 (스트림이 붙어 있고 스냅숏이 끝남 = 열린 건이 지금 상태)
func (d *daemon) mailReady() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.FeedUp && !d.st.Snapshot && !d.st.SnapshotEnd.IsZero()
}

// hourlyHist : 시가 바뀌었으면 지금 있는 경로를 "이번 시에 있었음" 으로 세고, 오래된 이력 지우고 저장 (1 분마다 봄).
// 저장을 시마다 = 갑자기 죽어도 잃는 것은 1 시간 안 (보통 끝낼 때도 저장)
func (d *daemon) hourlyHist() {
	d.mu.Lock()
	d.hour = hourOf(time.Now())
	changed := d.hour != d.histHour
	d.mu.Unlock()
	if !changed {
		return
	}
	d.mu.Lock()
	jt := judgeTimeOf(d.j.prof, d.histHour) // 지난 시 판정 시간
	d.st.JudgeLast, d.j.prof = jt, judgeProf{}
	m := d.j.hist.MarkHeld(d.hour)
	n := d.j.hist.Expire(d.hour - histKeepDays*24)
	d.histHour = d.hour
	d.scanOldInvalid()
	oi := d.oldInv
	d.rejudgeKnown()
	d.mu.Unlock()
	log.Printf("history : counted %d current routes, origins unseen for over %d days removed : %d", m, histKeepDays, n)
	log.Printf("stale RPKI Invalid : %d (over limit %d), %.1f s", len(oi.Rows), oi.Over, oi.Took.Seconds())
	if jt.N > 0 {
		log.Printf("judge time (average per route, sample %d) : %.2f µs = REG %.2f + BGP %.2f + RPKI %.2f + IRR %.2f", jt.N, jt.Total, jt.REG, jt.BGP, jt.RPKI, jt.IRR)
	}
	d.saveHist()
}

// backfillScores : 열린 건 모두를 지금 판정으로 한 번 다시 봄 (시작 / 판 올리기 뒤 한 번, 1 분마다 봄).
// 건의 점수 / 근거 (근거마다 점수 RScore 포함) 는 판정할 때만 바뀌므로, 판이 바뀌어 점수 규칙이 달라져도 그 경로에 update 가 와야 바뀜 :
// 다시 시작하면 봉수대 스냅숏이 모든 경로를 다시 보내 고쳐지지만, 무중단 판 올리기는 스트림을 넘겨받아 스냅숏이 없음
// (11-26 사용자 : /watch 근거를 펼치면 점수가 안 보임, 같은 날 White List -100 / IRR 한 가중치로 바꿈).
// 스냅숏이 끝나고 RPKI 가 있을 때 (근거가 빠지지 않게) 함. 약 13 만 건 = 1 ~ 2 초 (스트림은 봉수대 버퍼가 받아 둠).
// 지금도 의심이면 값을 고침 (점수가 바뀌었으면 DB 도). 의심이 아니게 됐으면 닫음 (rescore = 다시 판정, 11-27).
// 11-27 사용자 : 전에는 그대로 두고 다음 update 때 닫음 = 변동 없는 경로는 옛 점수 (event_level 을 high 로 바꾼 뒤의 mid 등) 로 며칠이고 남았음
func (d *daemon) backfillScores() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rescored || d.st.Snapshot || d.st.SnapshotEnd.IsZero() || d.j.rpki == nil {
		return
	}
	if nv, _ := d.j.rpki.Counts(); nv == 0 {
		return
	}
	d.rescored = true
	t0 := time.Now()
	n, changed, closed := d.rejudge(slices.Collect(maps.Values(d.es.open)), "rescore")
	if n+closed > 0 {
		log.Printf("open cases re-judged : %d (score changed %d, no longer suspicious = closed %d), %.1f s", n, changed, closed, time.Since(t0).Seconds())
	}
}

// rejudge : 열린 건들을 지금 표로 다시 판정 (update 없음). 의심 아니면 why 로 닫고, 다른 peer 블랙홀이면 blackhole 로 닫음, 점수가 바뀌면 DB.
// mu 를 잡은 채로. 돌려줌 = 다시 판정 / 점수 바뀜 / 닫음 수
func (d *daemon) rejudge(evs []*Event, why string) (n, changed, closed int) {
	now := time.Now().UTC().Format(bmpTime)
	var gone, known, roa, bh []*Event // 닫을 건 (도는 중에 map 을 지우지 않게 따로)
	for _, e := range evs {
		rt := Route{Add: true, Router: e.Router, PeerIP: e.Peer, PeerAS: e.PeerAS, Time: e.Last, Prefix: e.Prefix,
			Path: e.Path, PathLen: len(strings.Fields(e.Path)), Origin: e.Origin, OriginOK: true}
		v := d.j.Check(&rt)
		if v.Kind == JudgeClose { // 다른 peer 가 같은 (prefix, origin) 을 블랙홀로 가짐 (넘겨받은 블랙홀 표, 11-28). 건에는 community 가 없어 community 로는 못 봄
			bh = append(bh, e)
			continue
		}
		if v.Kind != JudgeDone { // 내부 경로 : 판정 밖 = 그대로 (다음 update 때)
			continue
		}
		if v.Watch == nil && (v.Level() == "" || levelRank(v.Level()) < d.es.MinLevel) {
			if v.Known { // 11-29 사용자 : known 넘게 있어 의심 아님 = 닫힌 이유 known (국제 Whitelist 이력), why 와 상관없이
				known = append(known, e)
			} else if roaNew(e, &v) { // 12-01 사용자 : ROA 가 생겨 의심 아님 = 닫힌 이유 roa, why 와 상관없이
				roa = append(roa, e)
			} else {
				gone = append(gone, e)
			}
			continue
		}
		old := e.Score
		d.es.fill(e, &rt, &v)
		n++
		if e.Score != old {
			changed++
			d.dbAdd(e)
		}
	}
	if why == "known" { // rejudgeKnown 인데 known 이 아닌 까닭으로 의심 아님 = 다시 판정 (12-01 : 전 = 모두 known 지남으로 잘못 남음)
		why = "rescore"
	}
	for _, e := range gone { // onClose 가 기록 파일 / DB / 셈
		d.es.close(e, now, why)
		closed++
	}
	for _, e := range roa {
		d.es.close(e, now, "roa")
		closed++
	}
	for _, e := range known {
		d.es.close(e, now, "known")
		closed++
	}
	for _, e := range bh {
		d.es.close(e, now, "blackhole")
		closed++
	}
	return n, changed, closed
}

// rejudgeGone : 1 분마다. 어떤 origin 을 가진 peer 가 없어진 prefix (이력 TakeGone) 와 같거나 덮이는 열린 국제 건을 다시 판정
// = 이전 origin 이 사라진 New Origin 건 (RPKI Notfound + IRR None) 은 Unknown 이 되어 닫힘 (11-28 사용자, 닫힌 이유 "owner-gone").
// 스냅숏 끝 뒤 첫 번은 모두 (스냅숏 동안은 Held 가 덜 세어져 보지 않았음). 감시 대역 건은 REG 규칙으로 열리므로 보지 않음
func (d *daemon) rejudgeGone() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Snapshot || !d.j.held || d.j.hist == nil {
		return
	}
	ps, all := d.j.hist.TakeGone()
	if !all && len(ps) == 0 {
		return
	}
	t0 := time.Now()
	var evs []*Event
	for _, e := range d.es.open {
		if e.Watch || e.Level != "high" { // New Origin 하이제킹만 (Unknown / mid 는 다시 볼 것 없음)
			continue
		}
		if all || slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Bits() <= e.Prefix.Bits() && p.Contains(e.Prefix.Addr()) }) {
			evs = append(evs, e)
		}
	}
	if len(evs) == 0 {
		return
	}
	n, changed, closed := d.rejudge(evs, "owner-gone")
	if closed > 0 || changed > 0 {
		log.Printf("re-judged after previous origin vanished : prefix %d (all %v), cases %d (score changed %d, closed %d), %.2f s", len(ps), all, n+closed, changed, closed, time.Since(t0).Seconds())
	}
}

// rejudgeKnown : 시마다 (hourlyHist, d.mu 잡은 채). 열린 국제 high 건을 다시 판정
// = update 없이 known 넘게 있게 된 New Origin 건은 BGP Known 이 되어 닫힘 (11-29 사용자 : 24 시간 지난 국제 건이 남아 있음, 닫힌 이유 "known").
// 판정은 update 때만 하므로, 판정 때 known 미만이던 경로는 다음 update 가 없으면 그대로 남았음
func (d *daemon) rejudgeKnown() {
	if d.st.Snapshot || !d.j.held || d.j.hist == nil || d.cfg.KnownHours == 0 {
		return
	}
	t0 := time.Now()
	var evs []*Event
	for _, e := range d.es.open {
		if !e.Watch && e.Level == "high" {
			evs = append(evs, e)
		}
	}
	if len(evs) == 0 {
		return
	}
	n, changed, closed := d.rejudge(evs, "known")
	if closed > 0 || changed > 0 {
		log.Printf("known re-judged : cases %d (score changed %d, closed %d), %.2f s", n+closed, changed, closed, time.Since(t0).Seconds())
	}
}

// saveHist : 이력 저장 (수 초)
func (d *daemon) saveHist() {
	d.mu.Lock()
	defer d.mu.Unlock()
	t0 := time.Now()
	if err := d.j.hist.Save(d.statePath("hist.tsv.gz")); err != nil {
		log.Printf("history save failed : %v", err)
		return
	}
	log.Printf("history saved : %d prefixes, %.1f s", d.j.hist.Len(), time.Since(t0).Seconds())
}

// save : 열린 건 저장
func (d *daemon) save() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.es.Save(d.statePath("events.json")); err != nil {
		log.Printf("open cases save failed : %v", err)
	}
}

// logStat : 1 분 셈 한 줄
func (d *daemon) logStat() {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, p := &d.st, &d.lastMin
	log.Printf("stat feed=%v lines=%d add=%d del=%d peer=%d router=%d bad=%d long=%d opened=%d closed=%d open=%d snapshot=%v rpki=%d",
		s.FeedUp, s.Lines-p.Lines, s.Adds-p.Adds, s.Dels-p.Dels, s.PeerLines-p.PeerLines, s.RouterLines-p.RouterLines,
		s.Bad-p.Bad, s.Long-p.Long, s.Opened-p.Opened, s.Closed-p.Closed, d.es.Len(), s.Snapshot, s.RPKISerial)
	d.lastMin = d.st
}

// applyASN : 새로 받은 AS 이름 (main 루프)
func (d *daemon) applyASN(r asnResult) {
	if r.err != nil {
		log.Printf("AS names fetch : %v", r.err)
	}
	if r.names == nil {
		return
	}
	if r.names.Len() == 0 {
		return // 받지도 읽지도 못함 = 직전 그대로
	}
	d.mu.Lock()
	d.asn = r.names
	d.mu.Unlock()
	log.Printf("AS names new table : %d", r.names.Len())
}

// startWatchDB : 감시 목록을 DB 로 (표가 비면 파일에서 넣음) + 사본. 실패하면 시작 목록 (DB 사본 또는 파일) 그대로
func (d *daemon) startWatchDB() {
	n, err := initWatchDB(d.dbw().db, d.cfg.WatchFile)
	if err != nil {
		log.Printf("watch list DB : %v (keeping file list)", err)
		return
	}
	if n > 0 {
		log.Printf("watch list DB : empty, loaded %d lines from file", n)
	}
	w, sum, err := loadWatchDB(d.dbw().db)
	if err != nil {
		log.Printf("watch list DB read : %v (keeping file list)", err)
		return
	}
	d.j.watch, d.watchSum = w, sum
	nr, nw := w.Counts()
	mv, cl := d.rewatch() // 꺼져 있던 / 판 올리기 동안 목록이 바뀌었을 수 있음
	n = d.rewhite()
	log.Printf("watch list = DB watch_list : reg %d / white %d, open cases registration line changed %d / closed %d / exception mark changed %d", nr, nw, mv, cl, n)
	d.writeWatchCopy(w)
}

// kickWatch : 화면에서 목록을 바꾼 뒤 (HTTP goroutine) -> main 이 바로 다시 읽음
func (d *daemon) kickWatch() {
	select {
	case d.watchKick <- struct{}{}:
	default:
	}
}

// tightenState : 전에 만든 상태 폴더 / 파일의 권한을 조임 (폴더 750, 파일 640 보다 느슨한 것만. 안쪽 폴더는 건드리지 않음)
func tightenState(dir string) {
	if fi, err := os.Stat(dir); err == nil {
		os.Chmod(dir, fi.Mode().Perm()&^0o027)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			os.Chmod(filepath.Join(dir, e.Name()), fi.Mode().Perm()&^0o037)
		}
	}
}
