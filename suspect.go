// SPDX-License-Identifier: Apache-2.0

package main

// suspect.go : 열린 의심 건을 (prefix, origin) 으로 묶음 (화면 / API / 하루 요약용)
//
// 의심 건은 (prefix, router, peer) 마다라 같은 하이재킹을 여러 peer 가 보면 수십 ~ 수백 건 (11-23 운영 : 6.4 만 건 = 6 천 묶음).
// 묶음 = 보인 router / peer 수 (퍼진 정도), 가장 높은 점수의 건의 등급 / 근거, 처음 (가장 이른) / 마지막 (가장 늦은) 시각.

import (
	"iter"
	"maps"
	"net/netip"
	"sort"
)

// Suspect : (prefix, origin) 묶음 하나 (JSON 으로 보임)
type Suspect struct {
	Prefix  netip.Prefix `json:"prefix"`
	Origin  uint32       `json:"origin"`
	Score   int          `json:"score"`
	Level   string       `json:"level"`
	Watch   bool         `json:"watch"`
	White   bool         `json:"white"`
	Peers   int          `json:"peers"`            // 이 묶음을 보인 (router, peer) 수
	Routers int          `json:"routers"`          // 라우터 수
	Reasons []string     `json:"reasons"`          // 점수가 가장 높은 건의 근거
	RScore  string       `json:"rscore,omitempty"` // 그 근거마다 점수 (Event.RScore)
	Path    string       `json:"path"`             // 그 건의 AS_PATH
	First   string       `json:"first"`            // 가장 이른 처음 시각 (BMP, UTC)
	Last    string       `json:"last"`

	// 집중 감시 대역 건이면 그 등록 줄 (점수가 가장 높은 건의 것, /watch 화면)
	WatchPrefix   netip.Prefix `json:"watch_prefix,omitzero"`
	WatchAS       uint32       `json:"watch_as,omitempty"`
	WatchDescr    string       `json:"watch_descr,omitempty"`
	WatchCategory int          `json:"watch_category,omitempty"`
}

// Suspects : 열린 건 묶기 (점수 높은 순, 같으면 peer 수 많은 순). mu 를 잡고 부름
func (es *Events) Suspects() []*Suspect {
	return groupEvents(maps.Values(es.open))
}

// groupEvents : 건들을 (prefix, origin) 으로 묶음 (점수 높은 순, 같으면 peer 수 많은 순). 잠금 안에서 부름.
// 근거 글 목록은 건의 것을 같이 씀 (화면은 보일 줄만 복사)
func groupEvents(evs iter.Seq[*Event]) []*Suspect {
	byKey := map[prefixKey]*Suspect{}
	routers := map[prefixKey]map[netip.Addr]bool{}
	for e := range evs {
		k := prefixKey{e.Prefix, e.Origin}
		s := byKey[k]
		if s == nil {
			s = &Suspect{Prefix: e.Prefix, Origin: e.Origin, Score: -1 << 30, First: e.First, Last: e.Last}
			byKey[k], routers[k] = s, map[netip.Addr]bool{}
		}
		s.Peers++
		routers[k][e.Router] = true
		if e.Score > s.Score {
			s.Score, s.Level, s.Watch, s.White, s.Reasons, s.RScore, s.Path = e.Score, e.Level, e.Watch, e.White, e.Reasons, e.RScore, e.Path
			s.WatchPrefix, s.WatchAS, s.WatchDescr, s.WatchCategory = e.WatchPrefix, e.WatchAS, e.WatchDescr, e.WatchCategory
		}
		if e.First < s.First { // BMP 시각 글자는 길이가 같아 글자 비교 = 시각 비교
			s.First = e.First
		}
		if e.Last > s.Last {
			s.Last = e.Last
		}
	}
	list := make([]*Suspect, 0, len(byKey))
	for k, s := range byKey {
		s.Routers = len(routers[k])
		list = append(list, s)
	}
	sort.Slice(list, func(a, b int) bool {
		if list[a].Score != list[b].Score {
			return list[a].Score > list[b].Score
		}
		if list[a].Peers != list[b].Peers {
			return list[a].Peers > list[b].Peers
		}
		if pa, pb := list[a].Prefix.String(), list[b].Prefix.String(); pa != pb {
			return pa < pb
		}
		return list[a].Origin < list[b].Origin // 같은 prefix 의 다른 origin (페이지가 바뀌어도 순서 그대로)
	})
	return list
}
