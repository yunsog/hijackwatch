// SPDX-License-Identifier: Apache-2.0

package main

// blackhole.go : 블랙홀로 받은 경로 표 (11-28 사용자)
//
// 같은 (prefix, origin) 을 한 peer 는 블랙홀 community 를 붙여, 다른 peer 는 community 를 떼고 보내는 일이 있음
// (예 203.0.113.53/32 AS64505 : peer A = 65535:666, peer B = 블랙홀 community 없음).
// 그래서 블랙홀 community 가 붙은 경로를 (router, peer, prefix) -> origin 으로 들고,
// 지금 어느 peer 든 그 (prefix, origin) 을 블랙홀로 가지고 있으면 community 가 없는 경로도 블랙홀로 봄.
// 블랙홀 경로는 전체 경로에 견주어 아주 적음 (수천 ~ 수만) = map 하나.
// 같은 꼴의 표를 "감시 대역 주인 AS 를 거쳐 받은 경로" (Judge.own, 11-28) 에도 씀.

import "net/netip"

const maxBlackholes = 500000 // 들고 있을 블랙홀 경로 상한 (넘으면 새 것은 안 넣음 = 그 경로는 community 로만 판정)

// bhRoute : 블랙홀 경로 하나의 열쇠 (peer 하나는 prefix 하나에 경로 하나)
type bhRoute struct {
	Router, Peer netip.Addr
	Prefix       netip.Prefix
}

// bhKey : (prefix, origin)
type bhKey struct {
	Prefix netip.Prefix
	Origin uint32
}

// Blackholes : 지금 블랙홀로 받은 경로 (잠금은 부르는 쪽 = daemon.mu)
type Blackholes struct {
	routes map[bhRoute]uint32 // 경로 -> origin
	n      map[bhKey]int      // (prefix, origin) -> 그것을 블랙홀로 가진 peer 수
	Over   int                // 상한 때문에 못 넣은 수
}

func NewBlackholes() *Blackholes {
	return &Blackholes{routes: map[bhRoute]uint32{}, n: map[bhKey]int{}}
}

// Add : 이 peer 가 prefix 를 origin 의 블랙홀 경로로 가짐. (prefix, origin) 이 처음 블랙홀이 되면 true.
// Add / Del / PeerDown / Reset 은 b 가 nil (표 없음) 이면 아무것도 안 함
func (b *Blackholes) Add(router, peer netip.Addr, p netip.Prefix, origin uint32) bool {
	if b == nil {
		return false
	}
	k := bhRoute{router, peer, p}
	if o, ok := b.routes[k]; ok {
		if o == origin {
			return false
		}
		b.Del(router, peer, p) // 같은 peer 의 옛 블랙홀 경로 (다른 origin)
	}
	if len(b.routes) >= maxBlackholes {
		b.Over++
		return false
	}
	b.routes[k] = origin
	key := bhKey{p, origin}
	b.n[key]++
	return b.n[key] == 1
}

// Del : 이 peer 의 prefix 경로가 블랙홀이 아님 (del, 블랙홀 community 없는 경로로 바뀜)
func (b *Blackholes) Del(router, peer netip.Addr, p netip.Prefix) {
	if b == nil {
		return
	}
	k := bhRoute{router, peer, p}
	o, ok := b.routes[k]
	if !ok {
		return
	}
	delete(b.routes, k)
	key := bhKey{p, o}
	if b.n[key]--; b.n[key] <= 0 {
		delete(b.n, key)
	}
}

// Has : 지금 어느 peer 든 (prefix, origin) 을 블랙홀로 가졌는지. b 가 nil (상주 모드 밖) 이면 false
func (b *Blackholes) Has(p netip.Prefix, origin uint32) bool {
	return b != nil && b.n[bhKey{p, origin}] > 0
}

// HasOther : 이 peer 말고 다른 peer 가 (prefix, origin) 을 가졌는지 (이 peer 의 옛 경로는 지금 판정하는 경로로 바뀌므로 빼고 셈). nil 이면 false
func (b *Blackholes) HasOther(router, peer netip.Addr, p netip.Prefix, origin uint32) bool {
	if b == nil {
		return false
	}
	n := b.n[bhKey{p, origin}]
	if o, ok := b.routes[bhRoute{router, peer, p}]; ok && o == origin {
		n--
	}
	return n > 0
}

// PeerDown : 그 peer 의 블랙홀 경로 모두 뺌. router 만 주고 peer 가 비면 (zero) 그 router 의 모든 peer
func (b *Blackholes) PeerDown(router, peer netip.Addr) {
	if b == nil {
		return
	}
	for k := range b.routes {
		if k.Router == router && (!peer.IsValid() || k.Peer == peer) {
			b.Del(k.Router, k.Peer, k.Prefix)
		}
	}
}

// Reset : 스트림 다시 연결 (스냅숏으로 처음부터)
func (b *Blackholes) Reset() {
	if b == nil {
		return
	}
	b.routes, b.n = map[bhRoute]uint32{}, map[bhKey]int{}
}

// Len : 블랙홀 경로 수, 서로 다른 (prefix, origin) 수
func (b *Blackholes) Len() (routes, keys int) { return len(b.routes), len(b.n) }

// bhSaved : 판 올리기 때 넘기는 꼴 (handover.json)
type bhSaved struct {
	Router string `json:"r"`
	Peer   string `json:"p"`
	Prefix string `json:"x"`
	Origin uint32 `json:"o"`
}

// Save : 넘길 목록
func (b *Blackholes) Save() []bhSaved {
	out := make([]bhSaved, 0, len(b.routes))
	for k, o := range b.routes {
		out = append(out, bhSaved{k.Router.String(), k.Peer.String(), k.Prefix.String(), o})
	}
	return out
}

// Load : 넘겨받은 목록을 넣음 (틀린 줄은 건너뜀). 넣은 수
func (b *Blackholes) Load(list []bhSaved) int {
	n := 0
	for _, s := range list {
		r, err1 := netip.ParseAddr(s.Router)
		p, err2 := netip.ParseAddr(s.Peer)
		x, err3 := netip.ParsePrefix(s.Prefix)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		b.Add(r, p, x, s.Origin)
		n++
	}
	return n
}
