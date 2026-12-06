// SPDX-License-Identifier: Apache-2.0

package main

// main.go : 명령줄
//
//   hijackwatch -t                                   설정 / 감시 목록 검사
//   hijackwatch -replay <dump> [-rpki-file f] [-o f]  봉수대 kafka_dump 표본을 판정 (시험, 속도 측정)
//   hijackwatch -rov -rpki-file f < 목록               "prefix AS" 줄마다 RPKI 상태 (해태와 대조)
//   hijackwatch -irr-fetch                           IRR 덤프 받기 (설정 [irr], 하루 한 번 cron)
//   hijackwatch -compare 기존.tsv [-events f]         기존 hijack.mon 열린 행과 나란히 비교 (compare.go)
//   hijackwatch -kr-watch kr_ipv4.tsv,kr_ipv6.tsv [-kr-move 구분:AS] -o f   국내 할당 -> 집중 감시 대역 구분 7 줄 (krwatch.go)
//   hijackwatch -import-watch f [-undo]              감시 목록 줄 파일을 DB watch_list 에 (watchdb.go)
//   hijackwatch -mail-test 주소                       [mail] 설정으로 시험 메일 한 통 (mail.go)
//   hijackwatch -useradd ID -role admin [-group g] [-name 이름] [-token]   계정 만들기 (첫 Admin / 앞단용 토큰, authdb.go)
//   hijackwatch [-c 설정]                            상주 모드 (봉수대 줄 스트림 받기 + 판정 + 의심 건 + API, daemon.go)

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"runtime"
	"runtime/pprof"
	"strings"
	"time"
)

// version : 프로그램 판. 바꾸면 -version / 웹 User-Agent 에 같이 나감
const version = "0.5.0"

const (
	rpkiTimeout = 5 * time.Minute // 해태 /json-delta 전체 받기 (약 85 MB)
	rpkiMaxBody = 1 << 30         // 응답 크기 상한
)

func main() {
	conf := flag.String("c", defConfig, "config file")
	test := flag.Bool("t", false, "only check the config / watch list, then exit")
	replay := flag.String("replay", "", "judge a Bongsudae kafka_dump file (unicast_prefix, .gz allowed)")
	rpkiFile := flag.String("rpki-file", "", "file with a saved Haetae /json-delta (if absent, fetched from config rpki.url)")
	outFile := flag.String("o", "", "suspect list file (stdout if absent)")
	rov := flag.Bool("rov", false, "RPKI state for each 'prefix AS' line on stdin (to compare with Haetae /api/v1/validity)")
	irrFetch := flag.Bool("irr-fetch", false, "download all dumps in config [irr] into irr.dir, then exit (once a day)")
	cpuProf := flag.String("cpuprofile", "", "CPU profile file (view with go tool pprof, for testing)")
	compare := flag.String("compare", "", "compare the legacy hijack.mon open-row TSV with open focused watch-range cases (use with -events)")
	events := flag.String("events", "/var/lib/hijackwatch/events.json", "open-cases file read by -compare")
	resume := flag.Bool("resume", false, "start as a version upgrade (added when the old version execs, handover.go)")
	importInc := flag.String("import-incidents", "", "load the real hijack history TSV (nms hijack DB confirm=1 export) into the [db] incident table, then exit")
	krWatch := flag.String("kr-watch", "", "domestic allocation list (KISA TSV, comma-separated for several) -> category 7 focused watch-range line file (-o) + review (-o file.review.tsv)")
	krMove := flag.String("kr-move", "", "-kr-watch : drop existing lines with this category:AS and write anew (e.g. 3:64511)")
	importWatch := flag.String("import-watch", "", "load a watch list line file (-kr-watch result) into [db] watch_list, then exit")
	undo := flag.Bool("undo", false, "undo -import-watch (remove inserted lines, re-insert deleted ones)")
	mailTest := flag.String("mail-test", "", "send one test mail to this address via config [mail] (sent regardless of enable)")
	hoCheck := flag.Bool("handover-check", false, "pre-upgrade check : read config / watch list and print the handover format version")
	userAddID := flag.String("useradd", "", "create an account in the [db] account table, then exit (prints a temporary password / token once; first Admin / front-end token)")
	userRole := flag.String("role", "viewer", "-useradd : role viewer / operator / admin")
	userGroup := flag.String("group", "", "-useradd : group of an Operator ([auth] group.<key>)")
	userName := flag.String("name", "", "-useradd : name")
	userToken := flag.Bool("token", false, "-useradd : token account (Authorization: Bearer token, no password / OTP)")
	showVer := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()
	if *showVer {
		fmt.Println("hijackwatch", version)
		return
	}

	if *cpuProf != "" {
		f, err := os.Create(*cpuProf)
		if err == nil && pprof.StartCPUProfile(f) == nil {
			defer pprof.StopCPUProfile()
		}
	}

	var err error
	switch {
	case *importInc != "":
		err = runImportIncidents(*conf, *importInc)
	case *mailTest != "":
		err = runMailTest(*conf, *mailTest)
	case *krWatch != "":
		err = runKRWatch(*conf, *krWatch, *krMove, *outFile)
	case *importWatch != "":
		err = runImportWatch(*conf, *importWatch, *undo)
	case *userAddID != "":
		err = userAdd(*conf, *userAddID, *userRole, *userGroup, *userName, *userToken)
	case *hoCheck:
		err = handoverCheckMain(*conf)
	case *compare != "":
		err = runCompare(*compare, *events, os.Stdout)
	case *rov:
		err = runROV(*rpkiFile)
	case *irrFetch:
		err = runIRRFetch(*conf)
	default:
		err = run(*conf, *test, *replay, *rpkiFile, *outFile, *resume)
	}
	if err != nil {
		pprof.StopCPUProfile()
		fmt.Fprintln(os.Stderr, "hijackwatch :", err)
		os.Exit(1)
	}
}

// logf : 진행 기록 (stderr)
func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func run(conf string, test bool, replay, rpkiFile, outFile string, resume bool) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	w, from, err := initialWatch(cfg)
	if err != nil {
		return err
	}
	nr, nw := w.Counts()
	logf("config %s, watch list (%s) reg %d / white %d, IRR sources %d", conf, from, nr, nw, len(cfg.IRRSources))
	if test {
		return nil
	}
	if replay == "" {
		return runDaemon(conf, resume)
	}
	k, err := loadRPKI(cfg.RPKIURL, rpkiFile)
	if err != nil {
		return err
	}
	nv, na := k.Counts()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	logf("RPKI session %s serial %d : VRP %d, ASPA %d, dropped %d (heap now %d MB)", k.Session, k.Serial, nv, na, k.Bad, ms.HeapAlloc>>20)
	j := &Judge{cfg: cfg, watch: w, rpki: k, irr: loadIRRLog(cfg)}
	j.setProviders()
	out := io.Writer(os.Stdout)
	if outFile != "" {
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	return runReplay(j, replay, out)
}

// loadIRRLog : 설정에 IRR 이 있으면 받아 둔 파일로 표를 만들고 source 마다 셈을 기록 (없으면 nil)
func loadIRRLog(cfg *Config) *IRR {
	if cfg.IRRDir == "" || len(cfg.IRRSources) == 0 {
		return nil
	}
	t0 := time.Now()
	x, errs := LoadIRR(cfg.IRRDir, cfg.IRRSources)
	for _, e := range errs {
		logf("IRR read failed (only that file is skipped) : %v", e)
	}
	for i, s := range x.Sources {
		st := x.Stat[i]
		logf("IRR %-8s route %d, route6 %d, overlap %d, dropped %d", s.Name, st.Routes, st.Route6, st.Dup, st.Bad)
		for _, b := range st.BadSample {
			logf("    drop reasons : %s", b)
		}
	}
	nr := x.Len()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	logf("IRR total : route + route6 %d, %.1f s (heap now %d MB)", nr, time.Since(t0).Seconds(), ms.HeapAlloc>>20)
	return x
}

// runIRRFetch : -irr-fetch
func runIRRFetch(conf string) error {
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if cfg.IRRDir == "" || len(cfg.IRRSources) == 0 {
		return fmt.Errorf("config has no [irr] dir / source")
	}
	errs := FetchIRR(cfg.IRRDir, cfg.IRRSources, logf)
	for _, e := range errs {
		logf("IRR download failed (keeping previous file) : %v", e)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d IRR dumps failed", len(errs))
	}
	return nil
}

// runROV : 'prefix AS' 줄 (공백 / 탭 구분, AS 는 숫자 또는 AS 숫자) -> 'prefix AS 상태'
func runROV(rpkiFile string) error {
	if rpkiFile == "" {
		return fmt.Errorf("-rov needs -rpki-file")
	}
	k, err := loadRPKI("", rpkiFile)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(os.Stdin)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		p, err1 := netip.ParsePrefix(f[0])
		as, err2 := parseASText(f[1])
		if err1 != nil || err2 != nil {
			fmt.Fprintf(w, "%s %s error\n", f[0], f[1])
			continue
		}
		state, _ := k.Validate(p.Masked(), as, true, false)
		fmt.Fprintf(w, "%s AS%d %s\n", f[0], as, rovName[state])
	}
	return sc.Err()
}

// loadRPKI : 파일이 있으면 파일, 없으면 해태에서 전체를 받음
func loadRPKI(url, file string) (*RPKI, error) {
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return LoadJSONDelta(f)
	}
	if url == "" {
		return nil, fmt.Errorf("RPKI : neither config rpki.url nor -rpki-file given")
	}
	d, err := fetchJSONDelta(url, nil)
	if err != nil {
		return nil, err
	}
	return newRPKI(d)
}

// fetchJSONDelta : 해태 /json-delta. k 가 있으면 그 표 다음의 변경분을 (기록 밖이면 해태가 전체를 줌)
func fetchJSONDelta(url string, k *RPKI) (*jsonDelta, error) {
	if k != nil {
		url = fmt.Sprintf("%s?session=%s&serial=%d", url, neturl.QueryEscape(k.Session), k.Serial)
	}
	cl := &http.Client{Timeout: rpkiTimeout}
	resp, err := cl.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RPKI : %s : %s", url, resp.Status)
	}
	return decodeJSONDelta(io.LimitReader(resp.Body, rpkiMaxBody))
}

// handoverCheckMain : -handover-check (옛 판이 새 실행 파일로 부름). 출력은 "handover <판>" 한 줄만
// (옛 판은 stdout + stderr 를 같이 읽음 -> 설정 경고 로그 (모르는 키 ..) 가 섞이면 판이 다르다고 봄 = 로그는 버림, 12-01)
func handoverCheckMain(conf string) error {
	log.SetOutput(io.Discard)
	cfg, err := LoadConfig(conf)
	if err != nil {
		return err
	}
	if _, _, err := initialWatch(cfg); err != nil {
		return err
	}
	if cfg.MitigDir != "" {
		if _, err := os.Stat(cfg.MitigDir); err != nil {
			return err
		}
	}
	fmt.Printf("handover %d\n", handoverVersion)
	return nil
}
