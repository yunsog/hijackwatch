// SPDX-License-Identifier: Apache-2.0

package main

// event.go : 의심 건 열기 / 닫기 + 열린 건 저장
//
// 열쇠 = (prefix, router, peer) : 기존 hijack.mon 의 hijacked 행과 같은 단위 (나란히 비교할 수 있게).
// 열기 : 판정 결과가 의심 (감시 대역 규칙 또는 등급 있음)
// 닫기 :
//   del (철회) / 블랙홀 community                   기존과 같음
//   peer down = 그 router + peer, router term = 그 router 모두     기존과 같음
//   같은 열쇠에 의심 아닌 경로가 다시 옴 (BGP 는 같은 peer 의 새 경로가 옛 경로를 대신함)  기존 툴은 닫지 않음
//   같은 열쇠에 다른 origin 의 의심 경로가 옴 = 옛 건 닫고 새로 엶 (origin 이 바뀐 것은 새 일)
//   스트림 다시 연결 : 스냅숏 앞에서 MarkAll, 스냅숏 끝에서 SweepUnseen = 다시 나오지 않은 건 닫음
// 시각은 BGP (BMP) 시각 글자 (UTC) 그대로.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxEvents = 5000000 // 열린 건 수 상한 (넘으면 새로 열지 않고 셈)

type evKey struct {
	Prefix       netip.Prefix
	Router, Peer netip.Addr
}

// Event : 의심 건 하나 (JSON 으로 저장)
type Event struct {
	ID      uint64       `json:"id"`
	Prefix  netip.Prefix `json:"prefix"`
	Router  netip.Addr   `json:"router"`
	Peer    netip.Addr   `json:"peer"`
	PeerAS  uint32       `json:"peer_as"`
	Origin  uint32       `json:"origin"`
	Path    string       `json:"path"`
	Score   int          `json:"score"`
	Level   string       `json:"level"`
	Watch   bool         `json:"watch"`            // 감시 대역 규칙 (메일 대상)
	White   bool         `json:"white"`            // 예외 (메일 안 함)
	Reasons []string     `json:"reasons"`          // 근거 글
	RScore  string       `json:"rscore,omitempty"` // 근거마다 점수 ("80 -60 0", Reasons 와 같은 순서, 합 = Score). 11-25 전 건 = ""
	First   string       `json:"first"`            // 처음 본 시각
	Last    string       `json:"last"`             // 마지막으로 본 시각
	End     string       `json:"end,omitempty"`
	Episode uint64       `json:"episode,omitempty"` // 발생 번호 (11-27 사용자) = 이 (prefix, origin) 의 열린 건이 하나도 없을 때 연 건의 ID. 그 뒤 닫히기 전까지 연 건은 같은 번호 (0 = 이 판 전 건)
	EndWhy  string       `json:"end_why,omitempty"` // del / blackhole / recv:<AS> (의심 아닌 경로 수신, 전 normal) / owner:<AS> (다른 peer 에 주인 경유 경로, 11-28) / rescore / owner-gone (이전 origin 사라짐 = 다시 판정, 11-28) / known (BGP Known 이 되어 의심 아님 = known 지남, 국제 Whitelist 이력, 11-29) / roa (ROA 가 생겨 RPKI valid = 의심 아님, 12-01) / origin / peer-down / router-term / stale / watch (감시 목록 바뀜)

	// 감시 대역 규칙에 걸렸을 때 그 등록 줄 (메일의 "공인정보")
	WatchPrefix   netip.Prefix `json:"watch_prefix,omitzero"`
	WatchAS       uint32       `json:"watch_as,omitempty"`
	WatchDescr    string       `json:"watch_descr,omitempty"`
	WatchCategory int          `json:"watch_category,omitempty"` // 감시 대역 구분 (회사 / 망 ..) = 메일 받는 사람 고르기 (mail.to.<구분>)
	OldCategory   int          `json:"watch_level,omitempty"`    // 11-25 전 이름 (읽을 때만 : LoadEvents 가 WatchCategory 로 옮김)
	Mailed        time.Time    `json:"mailed,omitzero"`          // 마지막으로 메일에 담은 시각

	seen bool // 스냅숏에서 다시 나왔는지
}

func (e *Event) key() evKey { return evKey{e.Prefix, e.Router, e.Peer} }

type Events struct {
	open     map[evKey]*Event
	eps      map[prefixKey]*epOpen // (prefix, origin) -> 지금 발생 (열린 건 수) = 발생 번호 정하기
	nextID   uint64
	MinLevel int               // 감시 대역 밖 경로는 등급 순위 (levelRank) 가 이 이상일 때만 엶 (0 = 등급 있으면 모두)
	strs     map[string]string // 근거 글 / AS_PATH 를 같은 글끼리 공유 (같은 (prefix, origin) 을 여러 peer 가 봄)
	Over     int               // 상한 때문에 열지 못한 수
	OnOpen   func(*Event)      // 새로 열 때 (메일 / 기록), nil 이면 안 부름
	OnClose  func(*Event)      // 닫을 때 (기록)
}

func NewEvents() *Events {
	return &Events{open: map[evKey]*Event{}, eps: map[prefixKey]*epOpen{}, nextID: 1, strs: map[string]string{}}
}

// epOpen : (prefix, origin) 하나의 지금 발생 = 발생 번호 + 열린 건 수 (0 이 되면 그 발생이 끝남 = 다음에 열면 새 발생)
type epOpen struct {
	id uint64
	n  int
}

// joinEp : 건을 발생에 넣음. 열린 같은 (prefix, origin) 이 있으면 그 번호, 없으면 이 건의 번호 (읽은 건은 가진 번호 그대로, 옛 건 = 0)
func (es *Events) joinEp(e *Event, fresh bool) {
	k := prefixKey{e.Prefix, e.Origin}
	if c := es.eps[k]; c != nil {
		e.Episode = c.id
		c.n++
		return
	}
	if fresh {
		e.Episode = e.ID
	}
	es.eps[k] = &epOpen{e.Episode, 1}
}

// leaveEp : 건이 닫힘
func (es *Events) leaveEp(e *Event) {
	k := prefixKey{e.Prefix, e.Origin}
	if c := es.eps[k]; c != nil {
		if c.n--; c.n <= 0 {
			delete(es.eps, k)
		}
	}
}

const maxStrs = 500000 // 공유 글 표 크기 상한 (넘으면 비우고 새로. 이미 쓰는 글은 그대로 남음)

// intern : 같은 글이면 먼저 것을 씀 (메모리 공유)
func (es *Events) intern(s string) string {
	if t, ok := es.strs[s]; ok {
		return t
	}
	if len(es.strs) >= maxStrs {
		es.strs = map[string]string{}
	}
	es.strs[s] = s
	return s
}

// Len : 열린 건 수
func (es *Events) Len() int { return len(es.open) }

// Route : add 경로 하나의 판정 결과를 반영
func (es *Events) Route(r *Route, v *Verdict) {
	k := evKey{r.Prefix, r.Router, r.PeerIP}
	old := es.open[k]
	if v.Kind == JudgeClose { // 블랙홀
		es.close(old, r.Time, "blackhole")
		return
	}
	if v.Kind != JudgeDone {
		return
	}
	if v.Watch == nil && (v.Level() == "" || levelRank(v.Level()) < es.MinLevel) { // 의심 아님 (감시 대역 밖은 문턱 이상만)
		why := "recv:" + strconv.FormatUint(uint64(r.Origin), 10) // 11-27 사용자 : 화면 "Origin AS1234 로 수신" (전 normal)
		if old != nil && old.Origin == r.Origin && v.Known {      // 11-29 사용자 : 같은 경로가 known 넘게 있음 = known (국제 Whitelist 이력)
			why = "known"
		} else if old != nil && old.Origin == r.Origin && roaNew(old, v) { // 12-01 사용자 : ROA 가 생겨 RPKI valid 가 됨
			why = "roa"
		}
		es.close(old, r.Time, why)
		return
	}
	if old != nil && old.Origin != r.Origin {
		es.close(old, r.Time, "origin")
		old = nil
	}
	if old != nil { // 이미 열린 건 : 값만 고침
		es.fill(old, r, v)
		return
	}
	if len(es.open) >= maxEvents {
		es.Over++
		return
	}
	e := &Event{ID: es.nextID, Prefix: r.Prefix, Router: r.Router, Peer: r.PeerIP, First: r.Time}
	es.nextID++
	es.fill(e, r, v)
	es.joinEp(e, true)
	es.open[k] = e
	es.notify(es.OnOpen, e)
}

// fill : 경로 / 판정 값을 건에 넣음 (새로 열 때와 고칠 때). 글은 공유
func (es *Events) fill(e *Event, r *Route, v *Verdict) {
	e.PeerAS, e.Origin, e.Path, e.Last, e.seen = r.PeerAS, r.Origin, es.intern(r.Path), r.Time, true
	e.Score, e.Level, e.Watch, e.White = v.Score, v.Level(), v.Watch != nil, v.White != nil
	if v.Watch != nil {
		e.WatchPrefix, e.WatchAS, e.WatchDescr, e.WatchCategory = v.Watch.Prefix, v.Watch.AS, v.Watch.Descr, v.Watch.Category
	}
	e.Reasons = e.Reasons[:0]
	for _, x := range v.Reasons {
		e.Reasons = append(e.Reasons, es.intern(x.Text))
	}
	e.RScore = es.intern(scoreText(v.Reasons))
}

// rovText : 12-03 전 근거 글의 RPKI 이름 -> ROV (열린 건 파일을 읽을 때. DB 는 UPDATE 한 번, decisions 51)
var rovText = strings.NewReplacer("RPKI invalid", "ROV invalid", "RPKI valid", "ROV valid", "RPKI not-found", "ROV not-found", "RPKI Notfound", "ROV Notfound")

// roaNew : 열린 건은 RPKI invalid / not-found 였는데 지금 판정은 RPKI valid = ROA 가 새로 생김 (12-01 사용자, 닫힌 이유 "roa").
// 건에는 RPKI 상태 칸이 없어 근거 글 (judge.go checkRPKI) 로 봄
func roaNew(e *Event, v *Verdict) bool {
	if v.ROV != RovValid {
		return false
	}
	for _, x := range e.Reasons {
		if strings.HasPrefix(x, "ROV invalid") || strings.HasPrefix(x, "ROV not-found") || // 12-03 전 글 = "RPKI .."
			strings.HasPrefix(x, "RPKI invalid") || strings.HasPrefix(x, "RPKI not-found") {
			return true
		}
	}
	return false
}

// scoreText : 근거들의 점수 -> "80 -60 0" (Event.RScore, 글이라 같은 판정끼리 intern 으로 공유)
func scoreText(rs []Reason) string {
	var b strings.Builder
	for i, x := range rs {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.Itoa(x.Score))
	}
	return b.String()
}

// Get : 열쇠의 열린 건 (없으면 nil)
func (es *Events) Get(k evKey) *Event { return es.open[k] }

// Withdraw : del 경로 하나
func (es *Events) Withdraw(r *Route) {
	es.close(es.open[evKey{r.Prefix, r.Router, r.PeerIP}], r.Time, "del")
}

// PeerDown : 그 router + peer 의 열린 건 모두 닫음. 닫은 수
func (es *Events) PeerDown(router, peer netip.Addr, t string) int {
	return es.closeIf(t, "peer-down", func(e *Event) bool { return e.Router == router && e.Peer == peer })
}

// RouterDown : 그 router 의 열린 건 모두 닫음. 닫은 수
func (es *Events) RouterDown(router netip.Addr, t string) int {
	return es.closeIf(t, "router-term", func(e *Event) bool { return e.Router == router })
}

// MarkAll : 스냅숏 시작 (모든 열린 건을 "아직 다시 안 나옴" 으로)
func (es *Events) MarkAll() {
	for _, e := range es.open {
		e.seen = false
	}
}

// SweepUnseen : 스냅숏 끝 (다시 나오지 않은 건 닫음). 닫은 수
func (es *Events) SweepUnseen(t string) int {
	return es.closeIf(t, "stale", func(e *Event) bool { return !e.seen })
}

// closeIf : 조건에 맞는 열린 건을 닫음
func (es *Events) closeIf(t, why string, match func(*Event) bool) int {
	var list []*Event
	for _, e := range es.open {
		if match(e) {
			list = append(list, e)
		}
	}
	for _, e := range list {
		es.close(e, t, why)
	}
	return len(list)
}

// close : 건 하나를 닫음 (nil 이면 아무것도 안 함)
func (es *Events) close(e *Event, t, why string) {
	if e == nil {
		return
	}
	delete(es.open, e.key())
	es.leaveEp(e)
	e.End, e.EndWhy = t, why
	es.notify(es.OnClose, e)
}

func (es *Events) notify(fn func(*Event), e *Event) {
	if fn != nil {
		fn(e)
	}
}

// Open : 열린 건 목록 (점수 높은 순, 같으면 번호 순)
func (es *Events) Open() []*Event {
	list := make([]*Event, 0, len(es.open))
	for _, e := range es.open {
		list = append(list, e)
	}
	sort.Slice(list, func(a, b int) bool {
		if list[a].Score != list[b].Score {
			return list[a].Score > list[b].Score
		}
		return list[a].ID < list[b].ID
	})
	return list
}

// Save : 열린 건을 파일로 (한 줄에 JSON 하나). .tmp 에 쓴 뒤 이름 바꿈
func (es *Events) Save(path string) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fmt.Fprintf(w, "{\"next_id\":%d}\n", es.nextID)
	enc := json.NewEncoder(w)
	for _, e := range es.Open() {
		if err := enc.Encode(e); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadEvents : Save 한 파일 읽기 (없으면 빈 것). 틀린 줄은 건너뛰고 셈
func LoadEvents(path string) (*Events, int, error) {
	es := NewEvents()
	f, err := os.Open(filepath.Clean(path))
	if os.IsNotExist(err) {
		return es, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	bad := 0
	for n := 0; sc.Scan(); n++ {
		if n == 0 {
			var head struct {
				NextID uint64 `json:"next_id"`
			}
			if json.Unmarshal(sc.Bytes(), &head) == nil && head.NextID > 0 {
				es.nextID = head.NextID
				continue
			}
		}
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || !e.Prefix.IsValid() || len(es.open) >= maxEvents {
			bad++
			continue
		}
		e.seen = true
		for i, x := range e.Reasons { // 12-03 전 근거 글 "RPKI .." -> "ROV .." (DB 는 한 번 바꿈, decisions 51)
			e.Reasons[i] = rovText.Replace(x)
		}
		if e.WatchCategory == 0 { // 11-25 전 파일
			e.WatchCategory = e.OldCategory
		}
		e.OldCategory = 0
		es.open[e.key()] = &e
		es.joinEp(&e, false)
		if e.ID >= es.nextID {
			es.nextID = e.ID + 1
		}
	}
	return es, bad, sc.Err()
}
