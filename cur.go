// SPDX-License-Identifier: Apache-2.0

package main

// cur.go : 지금 경로표 요약 (docs/plan.md 2 장 cur, decisions 16)
//
// peer (router, peer 주소) 마다 "prefix 번호 -> 이력 칸" 을 들고, 이력 (hist.go) 의 Held (이 경로를 가진 peer 수) 를 맞춤.
// 왜 peer 마다 : add 는 새 경로일 수도, 같은 peer 의 옛 경로를 바꾸는 것일 수도 있고,
//               peer down 에는 del 줄이 없어 그 peer 가 무엇을 가졌는지 알아야 뺄 수 있음.
// 경로 7,000 만 줄을 그대로 들지 않으려고 칸 하나 = 1 바이트 (이력 칸 + 1, 0 = 없음) :
//   경로가 적은 peer = map[번호]칸, denseAt 개를 넘으면 []칸 (번호로 바로, prefix 약 130 만 = 1.3 MB).
// 이력 칸은 Held > 0 이면 지우거나 바꾸지 않으므로 (hist.go Expire / slotFor) 여기서 가리키는 칸은 늘 그 경로.

import "net/netip"

const denseAt = 1 << 16 // 이보다 경로가 많은 peer 는 배열로

type peerKey struct {
	Router, Peer netip.Addr
}

// peerRIB : peer 하나가 가진 경로 (prefix 번호 -> 이력 칸 + 1)
type peerRIB struct {
	small map[uint32]uint8
	dense []uint8
	n     int
}

type Cur struct {
	h      *History
	peers  map[peerKey]*peerRIB
	Routes int // 모든 peer 의 경로 수

	lastK  peerKey // 마지막으로 찾은 peer (스냅숏은 peer 마다 이어서 옴)
	lastPR *peerRIB
}

func NewCur(h *History) *Cur { return &Cur{h: h, peers: map[peerKey]*peerRIB{}} }

func (pr *peerRIB) get(id uint32) uint8 {
	if pr.dense != nil {
		if int(id) < len(pr.dense) {
			return pr.dense[id]
		}
		return 0
	}
	return pr.small[id]
}

// set : 칸 (0 = 지움). 경로 수가 denseAt 을 넘으면 배열로 옮김
func (pr *peerRIB) set(id uint32, v uint8) {
	if old := pr.get(id); old == 0 && v != 0 {
		pr.n++
	} else if old != 0 && v == 0 {
		pr.n--
	}
	if pr.dense == nil {
		if v == 0 {
			delete(pr.small, id)
		} else {
			pr.small[id] = v
		}
		if pr.n > denseAt {
			pr.toDense()
		}
		return
	}
	if int(id) >= len(pr.dense) {
		if v == 0 {
			return
		}
		pr.dense = append(pr.dense, make([]uint8, int(id)+1-len(pr.dense))...)
	}
	pr.dense[id] = v
}

func (pr *peerRIB) toDense() {
	var top uint32
	for id := range pr.small {
		top = max(top, id)
	}
	pr.dense = make([]uint8, top+1)
	for id, v := range pr.small {
		pr.dense[id] = v
	}
	pr.small = nil
}

// each : 가진 경로마다 (번호, 칸 + 1)
func (pr *peerRIB) each(fn func(id uint32, v uint8)) {
	if pr.dense != nil {
		for id, v := range pr.dense {
			if v != 0 {
				fn(uint32(id), v)
			}
		}
		return
	}
	for id, v := range pr.small {
		fn(id, v)
	}
}

// peer : peer 의 표 (make = 없으면 새로, 아니면 nil)
func (c *Cur) peer(router, peer netip.Addr, make bool) *peerRIB {
	k := peerKey{router, peer}
	if c.lastPR != nil && c.lastK == k {
		return c.lastPR
	}
	pr := c.peers[k]
	if pr == nil {
		if !make {
			return nil
		}
		pr = &peerRIB{small: map[uint32]uint8{}}
		c.peers[k] = pr
	}
	c.lastK, c.lastPR = k, pr
	return pr
}

// Add : 이 peer 가 prefix (번호 id) 를 이력 칸 slot 의 경로로 가짐 (같은 prefix 의 옛 경로는 바뀜)
func (c *Cur) Add(router, peer netip.Addr, id uint32, slot uint8) {
	pr := c.peer(router, peer, true)
	old, v := pr.get(id), slot+1
	if old == v {
		return
	}
	if old != 0 {
		c.h.hold(id, old-1, false)
	} else {
		c.Routes++
	}
	c.h.hold(id, slot, true)
	pr.set(id, v)
}

// Holders : 지금 prefix p 를 origin 의 경로로 가진 라우터 수 / (router, peer) 수. 잠금 안.
// peer 를 모두 훑음 (peer 수만큼) = 화면 한 페이지 줄에만 씀 (국제 화면 "예외로 처리된 BGP 정보" 의 라우터 수, 11-26)
func (c *Cur) Holders(p netip.Prefix, origin uint32) (routers, peers int) {
	id, ok := c.h.find(p)
	if !ok {
		return 0, 0
	}
	slot := -1
	for i, o := range c.h.ents[id].o {
		if o.First != 0 && o.Origin == origin {
			slot = i
			break
		}
	}
	if slot < 0 {
		return 0, 0
	}
	rs := map[netip.Addr]bool{}
	for k, pr := range c.peers {
		if pr.get(id) == uint8(slot)+1 {
			peers++
			rs[k.Router] = true
		}
	}
	return len(rs), peers
}

// Del : 이 peer 의 prefix 경로가 없어짐 (del, 또는 판정하지 않는 경로로 바뀜)
func (c *Cur) Del(router, peer netip.Addr, p netip.Prefix) {
	pr := c.peer(router, peer, false)
	if pr == nil {
		return
	}
	id, ok := c.h.find(p)
	if !ok {
		return
	}
	if old := pr.get(id); old != 0 {
		c.h.hold(id, old-1, false)
		pr.set(id, 0)
		c.Routes--
	}
}

// PeerDown : 그 peer 의 경로 모두 뺌. 뺀 수
func (c *Cur) PeerDown(router, peer netip.Addr) int {
	k := peerKey{router, peer}
	pr := c.peers[k]
	if pr == nil {
		return 0
	}
	pr.each(func(id uint32, v uint8) { c.h.hold(id, v-1, false) })
	delete(c.peers, k)
	c.lastPR = nil
	c.Routes -= pr.n
	return pr.n
}

// RouterDown : 그 router 의 peer 모두. 뺀 경로 수
func (c *Cur) RouterDown(router netip.Addr) int {
	n := 0
	for k := range c.peers {
		if k.Router == router {
			n += c.PeerDown(k.Router, k.Peer)
		}
	}
	return n
}

// Reset : 스트림 다시 연결 (스냅숏으로 처음부터 다시 셈)
func (c *Cur) Reset() {
	c.h.clearHeld()
	c.peers = map[peerKey]*peerRIB{}
	c.Routes, c.lastPR = 0, nil
}

// Peers : peer 수
func (c *Cur) Peers() int { return len(c.peers) }
