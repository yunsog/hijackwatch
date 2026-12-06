// SPDX-License-Identifier: Apache-2.0

package main

// config.go : 설정 파일 (기본 /etc/hijackwatch/hijackwatch.conf)
//
// 모양 (해태 / 봉수대와 같은 꼴)
//   # 주석 (줄 맨 앞, 또는 빈칸 / 탭 뒤의 # 부터 무시 = 주소 안의 # 은 값)
//   [local]                       구역
//   asn = 64500                   키 = 값
//   ibgp_routers = 192.0.2.1,     값이 쉼표로 끝나면 다음 줄에 이어짐
//                  192.0.2.2
//   [irr]
//   source.RIPE = auth, https://.../ripe.db.route.gz    키 이름의 일부가 값 (source.<이름>), 적은 순서 = 우선순위
// 같은 키 두 번 / 잘못된 값 = 오류 -> 시작하지 않음. 모르는 키 = 로그에만 남기고 건너뜀 (11-27 사용자 : 없앤 키가 남아도 시작).
// 망마다 다른 값 (우리 AS, 내부 라우터, 블랙홀 community) 은 코드에 두지 않고 여기에만.

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defConfig = "/etc/hijackwatch/hijackwatch.conf"

type Config struct {
	LocalAS       uint32              // [local] asn : 우리 AS (이 AS 의 peer = 내부 경로)
	ASPAProviders map[uint32]bool     // [aspa] providers : 우리 Transit (제공자) AS 번호. AS_PATH 맨 앞 AS 가 이것이면 ASPA downstream 검증 (12-03)
	ASPAFromASPA  bool                // [aspa] providers 가 없으면 true : 우리 AS ([local] asn) 가 해태 ASPA 에 등록한 제공자를 씀 (12-03)
	IBGPRouters   map[netip.Addr]bool // [local] ibgp_routers : 내부 경로를 볼 라우터 (나머지 라우터의 내부 경로는 안 봄)
	Blackhole     map[string]bool     // [local] blackhole : 이 community 가 하나라도 붙은 경로 = 하이재킹 아님
	BlackholeAny  map[string]bool     // [local] blackhole 의 *:N 꼴 = 뒤 값 N (앞 AS 는 아무거나)
	WatchFile     string              // [watch] file : 감시 목록
	RPKIURL       string              // [rpki] url : 해태 /json-delta 주소
	IRRDir        string              // [irr] dir : 덤프를 받아 두는 폴더
	IRRSources    []IRRSource         // [irr] source.<이름> = auth|nonauth, 주소, 주소 ... (적은 순서 = 우선순위)

	// 상주 모드
	FeedAddr        string          // [feed] addr : 봉수대 줄 스트림 (호스트:포트)
	FeedViews       string          // [feed] views : 받을 보기 (in-pre, in-post, out-pre, out-post, loc-rib 쉼표 / 비우면 모두)
	StateDir        string          // [state] dir : 열린 건 / 기록 / 마지막 RPKI 전체
	RPKIInterval    time.Duration   // [rpki] interval : 해태 변경분 받는 간격 (기본 10m = 해태 수집 주기)
	IRRInterval     time.Duration   // [irr] interval : IRR 덤프 받는 간격 (기본 1h)
	HTTPListen      string          // [http] listen : JSON API 주소 (비우면 끔)
	HTTPAllow       []netip.Prefix  // [http] allow : API 를 부를 수 있는 주소 (기본 127.0.0.1, ::1)
	TrustedProxies  []netip.Prefix  // [http] trusted_proxies : 이 주소에서 온 요청의 X-Forwarded-For 만 믿음 (기본 없음 = 헤더를 믿지 않음)
	CategoryNames   map[int]string  // [http] category.<n> : 감시 대역 구분 (회사 / 망 ...) 의 이름 (없으면 "구분 n")
	CategoryEN      map[int]string  // [http] category_en.<n> : 그 구분의 영어 화면 이름 (11-28 : 전에는 코드 사전에 박혀 있었음, 없으면 한국어 이름 그대로)
	Origins         []string        // [http] origins : 앞단 주소 (nms.example.com ..) = 그 사이트에서 보낸 POST 는 받음
	Guest           *ViewDef        // [auth] guest : 로그인 안 된 사람 (Guest) 이 볼 구분 (예 7, world). 없으면 Guest 는 로그인 화면만 (auth.go, 12-01 [http] 에서 옮김)
	AuthOn          bool            // [auth] enable : 로그인을 씀 (끄면 누구나 Admin = 전과 같음, [db] 필요, 12-01)
	Groups          []ViewDef       // [auth] group.<키> = 이름 : 구분, .. (world) = Operator 그룹이 볼 / 바꿀 구분과 순서
	Session         time.Duration   // [auth] session : 로그인 유지 (기본 12h)
	Notice          map[int]string  // [auth] notice.<n> : 로그인 화면 아래 경고 문구 (n 순서로 한 줄씩, 12-02)
	CookieSecure    bool            // [auth] cookie_secure : 쿠키를 https 에서만 (사용자가 https 로 볼 때)
	AlarmCategories map[int]bool    // [http] alarm_categories : 이 구분에 경보가 있으면 대시보드가 소리 (alarm_sound)
	AlarmSound      string          // [http] alarm_sound : 경보 소리 파일 (mp3) = 브라우저에 그 언어 목소리가 없을 때
	AlarmText       string          // [http] alarm_text : 경보 때 브라우저가 3 번 읽는 글 (기본 "BGP hijack detected")
	Lang            string          // [http] lang : auto | ko | en = 화면 기본 언어 (?lang / 쿠키가 없을 때, auto = 브라우저 Accept-Language)
	Embeds          []EmbedDef      // [dashboard] embed.<키>.<칸> : 대시보드 바깥 화면 카드 (embed.go, 12-01 옛 kibana_url / kibana_cut 를 일반화)
	MitigDir        string          // [http] mitigation_dir : category<n>.tmpl = 그 구분의 응급 조치 (라우터 설정) 틀
	ASNURL          string          // [asn] url : RIPE asnames asn.txt
	Mail            MailConfig      // [mail]
	DB              DBConfig        // [db]
	EventLevel      int             // [judge] event_level : 감시 대역 밖 경로는 이 등급 이상만 의심 건으로 엶 (high / mid / low = rankHigh .., 기본 mid)
	HistDays        int             // [judge] hist_days : 과거 BGP 근거 ("새 origin") 에서 다른 origin 을 찾는 기간 (기본 30, 0 = 끔). 켜는 때 = 이력이 known 만큼 쌓이면 (11-26)
	KnownHours      int             // [judge] known : 이만큼 넘게 BGP 테이블에 있던 경로는 "오래 있던 경로" BGP Known (감점, 6h / 7d 꼴, 기본 24h, 0 = 끔)
	ForgetHours     int             // [judge] forget : 이만큼 넘게 빠졌던 경로는 새로 셈 (기본 30d)
	WellKnown       map[wkPair]bool // [judge] well_known : 이미 아는 하이제킹 (origin:피해 AS 쉼표, 12-01 사용자). 국제 화면 따로 표, 대시보드 수량에서 뺌
}

// DBConfig : 의심 건 이력 (MySQL). host 가 비면 끔
type DBConfig struct {
	Host     string        // host : 주소 (포트를 안 쓰면 3306)
	Name     string        // name : database 이름 (기본 hijackwatch)
	User     string        // user : 계정 (기본 hijackwatch)
	PassFile string        // password_file : 비밀번호 파일 (권한 600, 첫 줄)
	Keep     time.Duration // keep : 감시 대역 밖 닫힌 건을 남길 기간 (기본 90d, 감시 대역 건은 늘 남김)
}

// MailConfig : 감시 대역 경보 메일 (기존 nms hijack.mail.py 와 같은 규칙)
type MailConfig struct {
	Enable   bool             // enable : false 면 보내지 않고 state/mail.log 에 보낼 내용만 남김 (간격은 보낸 것처럼)
	Server   string           // server : SMTP 주소 (기본 smtp.gmail.com)
	Port     int              // port : 465 = 처음부터 TLS, 587 = STARTTLS (기본 465)
	User     string           // user : 로그인 / 보내는 주소
	PassFile string           // password_file : 비밀번호 파일 (권한 600, 첫 줄)
	FromName string           // from_name : 보내는 이름 (기본 IP NOC)
	Subject  string           // subject : 제목 (기본 BGP hijack alarm)
	Interval time.Duration    // interval : 같은 건을 다시 보내는 간격 (기본 4h)
	To       map[int][]string // to.<구분> : 감시 대역 구분별 받는 사람
	Company  map[int]string   // company.<구분> : AS 에 보내는 메일의 서명 회사 (없으면 company.0)
	Summary  []string         // summary_to : 하루 요약 (감시 대역 밖, 지난 24 시간에 새로 생긴 high 묶음) 받는 사람 (비우면 끔)
	SumHour  int              // summary_hour : 하루 요약 보내는 시 (이 서버 시각, 기본 9)
}

// LoadConfig : 파일 읽기
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := &Config{ASPAProviders: map[uint32]bool{}, IBGPRouters: map[netip.Addr]bool{}, Blackhole: map[string]bool{}, BlackholeAny: map[string]bool{}, CategoryNames: map[int]string{}, CategoryEN: map[int]string{}, Notice: map[int]string{}, AlarmCategories: map[int]bool{}, AlarmText: "BGP hijack detected", Lang: "auto", ASNURL: asnURL,
		RPKIInterval: 10 * time.Minute, Session: 12 * time.Hour, IRRInterval: time.Hour, EventLevel: rankMid, HistDays: 30, KnownHours: 24, ForgetHours: histForgetHours,
		DB: DBConfig{Name: "hijackwatch", User: "hijackwatch", Keep: 90 * 24 * time.Hour},
		Mail: MailConfig{Server: "smtp.example.com", Port: 465, FromName: "hijackwatch", Subject: "BGP hijack alarm",
			Interval: 4 * time.Hour, To: map[int][]string{}, Company: map[int]string{}, SumHour: 9}}
	seen := map[string]bool{}
	sect, key, val, n := "", "", "", 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if key != "" { // 앞 줄이 쉼표로 끝남 = 이어지는 값
			val += line
		} else if line == "" {
			continue
		} else if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sect = strings.TrimSpace(line[1 : len(line)-1])
			continue
		} else {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("%s:%d : not 'key = value'", path, n)
			}
			key, val = sect+"."+strings.TrimSpace(k), strings.TrimSpace(v)
		}
		if strings.HasSuffix(val, ",") {
			continue
		}
		if seen[key] {
			return nil, fmt.Errorf("%s:%d : %s given twice", path, n, key)
		}
		seen[key] = true
		if err := c.set(key, val); errors.Is(err, errUnknownKey) {
			log.Printf("config %s:%d : unknown key %s (skipped)", path, n, key)
		} else if err != nil {
			return nil, fmt.Errorf("%s:%d : %s : %v", path, n, key, err)
		}
		key, val = "", ""
	}
	if key != "" {
		return nil, fmt.Errorf("%s : %s value ends with a comma", path, key)
	}
	c.ASPAFromASPA = len(c.ASPAProviders) == 0 // [aspa] providers 를 적으면 그 번호만, 안 적으면 우리 AS 의 ASPA 등록 제공자 (12-03 사용자)
	if err := c.checkViewDefs(); err != nil {  // 구분 이름 (category.<n>) 이 뒤에 나올 수 있어 다 읽은 뒤
		return nil, fmt.Errorf("%s : [auth] %v", path, err)
	}
	if err := c.checkEmbeds(); err != nil {
		return nil, fmt.Errorf("%s : %v", path, err)
	}
	return c, sc.Err()
}

// set : 키 하나의 값을 넣음
func (c *Config) set(key, val string) error {
	var err error
	switch key {
	case "local.asn":
		c.LocalAS, err = parseAS(val)
	case "aspa.providers":
		for _, s := range splitList(val) {
			a, e := parseAS(s)
			if e != nil {
				return e
			}
			c.ASPAProviders[a] = true
		}
	case "local.ibgp_routers":
		for _, s := range splitList(val) {
			a, e := netip.ParseAddr(s)
			if e != nil {
				return e
			}
			c.IBGPRouters[a] = true
		}
	case "local.blackhole":
		for _, s := range splitList(val) {
			c.Blackhole[s] = true
			if v, ok := strings.CutPrefix(s, "*:"); ok { // *:666 = 앞 AS 는 아무거나, 뒤 값이 666 (11-28 사용자)
				if _, e := strconv.ParseUint(v, 10, 16); e != nil {
					return fmt.Errorf("%q : after *: must be 0 ~ 65535", s)
				}
				c.BlackholeAny[v] = true
			}
		}
	case "watch.file":
		c.WatchFile = val
	case "rpki.url":
		c.RPKIURL = val
	case "irr.dir":
		c.IRRDir = val
	case "feed.addr":
		c.FeedAddr = val
	case "feed.views":
		c.FeedViews, err = checkViews(val)
	case "state.dir":
		c.StateDir = val
	case "rpki.interval":
		c.RPKIInterval, err = parseInterval(val, time.Minute)
	case "irr.interval":
		c.IRRInterval, err = parseInterval(val, time.Hour)
	case "http.listen":
		c.HTTPListen = val
	case "http.allow":
		c.HTTPAllow, err = parsePrefixList(val)
	case "http.trusted_proxies":
		c.TrustedProxies, err = parsePrefixList(val)
	case "judge.event_level":
		switch val {
		case "high":
			c.EventLevel = rankHigh
		case "mid":
			c.EventLevel = rankMid
		case "low":
			c.EventLevel = rankLow
		default:
			return fmt.Errorf("high / mid / low")
		}
	case "judge.hist_days":
		c.HistDays, err = strconv.Atoi(val)
		if err == nil && (c.HistDays < 0 || c.HistDays > 365) {
			err = fmt.Errorf("0 ~ 365")
		}
	case "judge.known":
		c.KnownHours, err = parseHours(val)
	case "judge.well_known":
		c.WellKnown, err = parseWellKnown(val)
	case "judge.forget":
		c.ForgetHours, err = parseHours(val)
		if err == nil && c.ForgetHours == 0 {
			err = fmt.Errorf("0 is not allowed")
		}
	case "http.origins":
		c.Origins = splitList(val)
	case "auth.guest":
		v := ViewDef{Key: "guest", Name: "Guest"}
		if err = v.setCats(val); err == nil {
			c.Guest = &v
		}
	case "auth.enable":
		c.AuthOn, err = strconv.ParseBool(val)
	case "auth.session":
		var h int
		h, err = parseHours(val)
		c.Session = time.Duration(h) * time.Hour
		if err == nil && (h < 1 || h > 24*30) {
			err = fmt.Errorf("1h ~ 30d")
		}
	case "auth.cookie_secure":
		c.CookieSecure, err = strconv.ParseBool(val)
	case "http.alarm_categories":
		for _, x := range splitList(val) {
			if x == "world" { // 대시보드 국제 줄 (감시 대역 밖 high)
				c.AlarmCategories[worldKey] = true
				continue
			}
			n, e := strconv.Atoi(x)
			if e != nil {
				return e
			}
			c.AlarmCategories[n] = true
		}
	case "http.alarm_sound":
		c.AlarmSound = val
	case "http.alarm_text":
		c.AlarmText = val
	case "http.lang":
		if val != "auto" && val != "ko" && val != "en" {
			return fmt.Errorf("http.lang = auto | ko | en")
		}
		c.Lang = val
	case "http.bmp_url": // 11-25 사용자 : "BMP 지금 경로" 버튼 뺌 (nms 화면으로 넘어감, nms 와 따로 동작). 옛 설정 파일이 멈추지 않게 받기만 함
	case "http.mitigation_dir":
		c.MitigDir = val
	case "asn.url":
		c.ASNURL = val
	case "asn.short_file": // 12-03 사용자 : 짧은 이름 파일 없앰 (asn.txt 만). 옛 설정 파일이 멈추지 않게 받기만 함
	case "db.host":
		c.DB.Host = val
	case "db.name":
		c.DB.Name = val
	case "db.user":
		c.DB.User = val
	case "db.password_file":
		c.DB.PassFile = val
	case "db.keep":
		var h int
		h, err = parseHours(val)
		c.DB.Keep = time.Duration(h) * time.Hour
		if err == nil && h < 24 {
			err = fmt.Errorf("1d or more")
		}
	case "mail.enable":
		c.Mail.Enable, err = strconv.ParseBool(val)
	case "mail.server":
		c.Mail.Server = val
	case "mail.port":
		c.Mail.Port, err = strconv.Atoi(val)
	case "mail.user":
		c.Mail.User = val
	case "mail.password_file":
		c.Mail.PassFile = val
	case "mail.from_name":
		c.Mail.FromName = val
	case "mail.subject":
		c.Mail.Subject = val
	case "mail.summary_to":
		c.Mail.Summary = splitList(val)
	case "mail.summary_hour":
		c.Mail.SumHour, err = strconv.Atoi(val)
		if err == nil && (c.Mail.SumHour < 0 || c.Mail.SumHour > 23) {
			err = fmt.Errorf("0 ~ 23")
		}
	case "mail.interval":
		c.Mail.Interval, err = parseInterval(val, time.Minute)
	default:
		if name, ok := strings.CutPrefix(key, "irr.source."); ok {
			return c.addIRRSource(name, val)
		}
		if lv, ok := strings.CutPrefix(key, "mail.to."); ok {
			n, err := strconv.Atoi(lv)
			if err != nil || n < 0 || len(splitList(val)) == 0 {
				return fmt.Errorf("mail.to.<category number> = address, address ...")
			}
			c.Mail.To[n] = splitList(val)
			return nil
		}
		if lv, ok := strings.CutPrefix(key, "mail.company."); ok {
			n, err := strconv.Atoi(lv)
			if err != nil || n < 0 || val == "" {
				return fmt.Errorf("mail.company.<category number> = name")
			}
			c.Mail.Company[n] = val
			return nil
		}
		if k, ok := strings.CutPrefix(key, "dashboard.embed."); ok {
			return c.setEmbed(k, val)
		}
		if k, ok := strings.CutPrefix(key, "auth.group."); ok {
			return c.setGroup(k, val)
		}
		if lv, ok := strings.CutPrefix(key, "http.category_en."); ok {
			n, err := strconv.Atoi(lv)
			if err != nil || n < 0 || val == "" {
				return fmt.Errorf("http.category_en.<category number> = English name")
			}
			c.CategoryEN[n] = val
			return nil
		}
		if lv, ok := strings.CutPrefix(key, "auth.notice."); ok {
			n, err := strconv.Atoi(lv)
			if err != nil || n < 0 || val == "" {
				return fmt.Errorf("auth.notice.<line number> = text")
			}
			c.Notice[n] = val
			return nil
		}
		if lv, ok := strings.CutPrefix(key, "http.category."); ok {
			n, err := strconv.Atoi(lv)
			if err != nil || n < 0 || val == "" {
				return fmt.Errorf("http.category.<category number> = name")
			}
			c.CategoryNames[n] = val
			return nil
		}
		return errUnknownKey
	}
	return err
}

// noticeLines : [auth] notice.<n> 를 n 순서로
func (c *Config) noticeLines() []string {
	keys := make([]int, 0, len(c.Notice))
	for n := range c.Notice {
		keys = append(keys, n)
	}
	sort.Ints(keys)
	out := make([]string, len(keys))
	for i, n := range keys {
		out[i] = c.Notice[n]
	}
	return out
}

// errUnknownKey : 모르는 키 (LoadConfig 가 로그에만 남기고 건너뜀)
var errUnknownKey = errors.New("unknown key")

// addIRRSource : "auth, https://..., ftp://..." -> source 하나
func (c *Config) addIRRSource(name, val string) error {
	f := splitList(val)
	if name == "" || strings.ContainsAny(name, "/\\. ") {
		return fmt.Errorf("bad source name : %q", name)
	}
	if len(f) < 2 || (f[0] != "auth" && f[0] != "nonauth") {
		return fmt.Errorf("value = auth or nonauth, address (one or more)")
	}
	if len(c.IRRSources) >= 255 {
		return fmt.Errorf("too many sources")
	}
	for _, u := range f[1:] {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "ftp://") {
			return fmt.Errorf("address must be http(s):// or ftp:// : %s", u)
		}
	}
	c.IRRSources = append(c.IRRSources, IRRSource{Name: strings.ToUpper(name), Auth: f[0] == "auth", URLs: f[1:]})
	return nil
}

// checkViews : 봉수대 보기 이름 확인 (kafka.md 9-1). "all" 이나 빈 값은 모두
func checkViews(val string) (string, error) {
	ok := map[string]bool{"in-pre": true, "in-post": true, "out-pre": true, "out-post": true, "loc-rib": true}
	vs := splitList(val)
	if len(vs) == 1 && vs[0] == "all" {
		return "all", nil
	}
	for _, v := range vs {
		if !ok[v] {
			return "", fmt.Errorf("unknown view %q (in-pre, in-post, out-pre, out-post, loc-rib, all)", v)
		}
	}
	return strings.Join(vs, ","), nil
}

// parseInterval : "5m", "24h" (min 보다 짧으면 오류)
func parseInterval(val string, min time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(val)
	if err != nil {
		return 0, err
	}
	if d < min {
		return 0, fmt.Errorf("shorter than %v", min)
	}
	return d, nil
}

// parseHours : "6h" / "7d" / "0" -> 시 수 (시 단위, 1 년까지)
func parseHours(val string) (int, error) {
	if val == "0" {
		return 0, nil
	}
	mul := 1
	if s, ok := strings.CutSuffix(val, "d"); ok {
		val, mul = s+"h", 24
	}
	d, err := time.ParseDuration(val)
	if err != nil {
		return 0, err
	}
	if d <= 0 || d%time.Hour != 0 {
		return 0, fmt.Errorf("hour units (6h, 7d)")
	}
	n := int(d/time.Hour) * mul
	if n > 365*24 {
		return 0, fmt.Errorf("longer than 1 year")
	}
	return n, nil
}

// wkPair : 이미 아는 하이제킹 한 쌍 (하이제킹 한 origin AS, 피해 AS)
type wkPair struct{ Origin, Victim uint32 }

// parseWellKnown : "64050:398478, AS1:AS2" -> 쌍 집합 (앞 = origin, 뒤 = 피해 AS)
func parseWellKnown(val string) (map[wkPair]bool, error) {
	out := map[wkPair]bool{}
	for _, x := range splitList(val) {
		o, v, ok := strings.Cut(x, ":")
		if !ok {
			return nil, fmt.Errorf("%q : must be origin:victimAS", x)
		}
		oa, err1 := parseASText(strings.TrimSpace(o))
		va, err2 := parseASText(strings.TrimSpace(v))
		if err := cmp.Or(err1, err2); err != nil {
			return nil, fmt.Errorf("%q : %v", x, err)
		}
		out[wkPair{oa, va}] = true
	}
	return out, nil
}

// splitList : "a, b,c" -> [a b c] (빈 것은 뺌)
func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// parsePrefixList : "1.2.3.0/24, 192.0.2.1, ::1" -> prefix 목록 (주소 하나 = /32, /128)
func parsePrefixList(val string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range splitList(val) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// stripComment : 줄 맨 앞 또는 빈칸 / 탭 뒤의 # 부터 뺌 (URL 의 #/view 같은 것은 남김)
func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}
