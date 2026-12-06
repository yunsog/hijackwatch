// SPDX-License-Identifier: Apache-2.0

package main

// graph.go : AS Path 그래프 (SVG). 기존 nms hijack.py PathGraph 와 같은 배치 :
//   origin AS 를 왼쪽 (0 열), 다음 AS 를 한 칸씩 오른쪽. 열 = origin 에서 가장 먼 거리.
//   경로마다 AS 순서가 반대라 순환을 만드는 선은 열 계산에서 뺌 (많이 관측된 선부터 넣고, 거꾸로 닿으면 뺌).
//   2 칸 넘게 건너뛰는 선은 사이 열에 빈 자리 (dummy) 를 두어 지나감. 열 안 순서 = origin 열은 관측 수, 그 뒤는 왼쪽 이웃 위치 평균.
//   선 굵기 = 관측 수, 가장 많은 선은 진하게. 테두리 초록 = AS Path 의 첫 AS (우리 라우터와 붙은 AS = 우리가 이 AS 에서 받음, "수신").

import (
	"fmt"
	"html"
	"html/template"
	"slices"
	"strconv"
	"strings"
)

// graphRow : 경로 하나 (건 하나)
type graphRow struct {
	Origin uint32
	Path   string // AS_PATH (peer 쪽 -> origin 쪽)
}

// pathGraph : SVG (경로가 없으면 ""). name = AS 짧은 이름
func pathGraph(rows []graphRow, name func(string) string, lang string) template.HTML {
	if len(rows) == 0 {
		return ""
	}
	nodes := map[string]int{} // AS -> 관측 수
	var nodeOrder []string
	edges := map[[2]string]int{} // (AS, AS) -> 관측 수
	var edgeOrder [][2]string
	lasts := map[string]int{}
	origins := map[string]bool{}
	for _, r := range rows {
		toks := strings.Fields(r.Path)
		if n := len(toks); n > 0 && strings.HasSuffix(toks[n-1], "..") { // 잘린 경로 끝 조각
			toks = toks[:n-1]
		}
		var path []string
		for i := len(toks) - 1; i >= 0; i-- { // origin 쪽부터, 같은 AS 는 한 번 (prepend, 다시 나온 AS)
			t := strings.Trim(toks[i], "{}")
			if t != "" && !slices.Contains(path, t) {
				path = append(path, t)
			}
		}
		origin := strconv.FormatUint(uint64(r.Origin), 10)
		if i := slices.Index(path, origin); i >= 0 {
			path = slices.Delete(path, i, i+1)
		}
		path = slices.Insert(path, 0, origin)
		origins[path[0]] = true
		lasts[path[len(path)-1]]++
		for _, a := range path {
			if _, ok := nodes[a]; !ok {
				nodeOrder = append(nodeOrder, a)
			}
			nodes[a]++
		}
		seen := map[[2]string]bool{}
		for i := 0; i+1 < len(path); i++ {
			e := [2]string{path[i], path[i+1]}
			if seen[e] {
				continue
			}
			seen[e] = true
			if _, ok := edges[e]; !ok {
				edgeOrder = append(edgeOrder, e)
			}
			edges[e]++
		}
	}

	// 순환을 만드는 선은 열 계산에서 뺌
	dag := map[[2]string]bool{}
	reach := func(a, b string) bool {
		todo, seen := []string{a}, map[string]bool{}
		for len(todo) > 0 {
			x := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if x == b {
				return true
			}
			if seen[x] {
				continue
			}
			seen[x] = true
			for e := range dag {
				if e[0] == x {
					todo = append(todo, e[1])
				}
			}
		}
		return false
	}
	byCount := slices.Clone(edgeOrder)
	slices.SortStableFunc(byCount, func(a, b [2]string) int { return edges[b] - edges[a] })
	for _, e := range byCount {
		if e[0] != e[1] && !reach(e[1], e[0]) {
			dag[e] = true
		}
	}

	// 열 = origin 에서 가장 먼 거리
	col := map[string]int{}
	for _, a := range nodeOrder {
		col[a] = 0
	}
	for range nodeOrder {
		changed := false
		for _, e := range edgeOrder {
			if dag[e] && col[e[1]] < col[e[0]]+1 {
				col[e[1]] = col[e[0]] + 1
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	// 건너뛰는 선 = 사이 열에 빈 자리 (열쇠 "~s~d~c")
	dummy := map[string]bool{}
	chains := map[[2]string][]string{}
	for _, e := range edgeOrder {
		ch := []string{e[0]}
		if dag[e] {
			for c := col[e[0]] + 1; c < col[e[1]]; c++ {
				k := "~" + e[0] + "~" + e[1] + "~" + strconv.Itoa(c)
				dummy[k], col[k] = true, c
				ch = append(ch, k)
			}
		}
		chains[e] = append(ch, e[1])
	}
	var adj [][2]string
	for _, e := range edgeOrder {
		ch := chains[e]
		for i := 0; i+1 < len(ch); i++ {
			if col[ch[i]] < col[ch[i+1]] {
				adj = append(adj, [2]string{ch[i], ch[i+1]})
			}
		}
	}

	// 열 안 배치
	const W, H, D, GX, GY, TOP, LEFT = 190.0, 64.0, 14.0, 70.0, 18.0, 40.0, 16.0
	ncol := 0
	for _, c := range col {
		ncol = max(ncol, c+1)
	}
	cols := make([][]string, ncol)
	for _, a := range nodeOrder {
		cols[col[a]] = append(cols[col[a]], a)
	}
	for _, e := range edgeOrder {
		ch := chains[e]
		for _, k := range ch[1 : len(ch)-1] {
			cols[col[k]] = append(cols[col[k]], k)
		}
	}
	hgt := func(k string) float64 {
		if dummy[k] {
			return D
		}
		return H
	}
	slices.SortStableFunc(cols[0], func(a, b string) int { return nodes[b] - nodes[a] })
	row := map[string]float64{}
	for i, k := range cols[0] {
		row[k] = float64(i)
	}
	for c := 1; c < ncol; c++ {
		bary := func(k string) float64 {
			sum, n := 0.0, 0
			for _, e := range adj {
				if y, ok := row[e[0]]; ok && e[1] == k {
					sum, n = sum+y, n+1
				}
			}
			if n == 0 {
				return 0
			}
			return sum / float64(n)
		}
		slices.SortStableFunc(cols[c], func(a, b string) int {
			ba, bb := bary(a), bary(b)
			if ba != bb {
				if ba < bb {
					return -1
				}
				return 1
			}
			return nodes[b] - nodes[a]
		})
		for i, k := range cols[c] {
			row[k] = float64(i)
		}
	}
	tot := make([]float64, ncol)
	maxTot := 0.0
	for c, x := range cols {
		for _, k := range x {
			tot[c] += hgt(k)
		}
		tot[c] += GY * float64(max(len(x)-1, 0))
		maxTot = max(maxTot, tot[c])
	}
	width := LEFT*2 + float64(ncol)*W + float64(ncol-1)*GX
	height := TOP + maxTot + 16
	pos := map[string][2]float64{}
	for c, x := range cols {
		y := TOP + (maxTot-tot[c])/2
		for _, k := range x {
			pos[k] = [2]float64{LEFT + float64(c)*(W+GX), y}
			y += hgt(k) + GY
		}
	}

	var b strings.Builder
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	fmt.Fprintf(&b, `<svg class="graph" width="%s" height="%s" viewBox="0 0 %s %s">`, f(width), f(height), f(width), f(height))
	hop := func(c int) string {
		if c == 0 {
			return "Origin"
		}
		return strconv.Itoa(c) + " hop"
	}
	for c := 0; c < ncol; c++ {
		x := LEFT + float64(c)*(W+GX) + W/2
		fmt.Fprintf(&b, `<line class="g-axis" x1="%s" y1="26" x2="%s" y2="%s"/><text class="g-colh" x="%s" y="16" text-anchor="middle">%s</text>`,
			f(x), f(x), f(height), f(x), hop(c))
	}
	emax := 1
	for _, n := range edges {
		emax = max(emax, n)
	}
	drawn := slices.Clone(edgeOrder)
	slices.SortStableFunc(drawn, func(a, b [2]string) int { return edges[a] - edges[b] })
	for _, e := range drawn {
		n, ch := edges[e], chains[e]
		x1, y1 := pos[e[0]][0]+W, pos[e[0]][1]+H/2
		seg := "M" + f(x1) + "," + f(y1)
		lx, ly, first := 0.0, 0.0, true
		for _, k := range ch[1:] {
			x2, y2 := pos[k][0], pos[k][1]+hgt(k)/2
			mx := (x1 + x2) / 2
			seg += fmt.Sprintf(" C%s,%s %s,%s %s,%s", f(mx), f(y1), f(mx), f(y2), f(x2), f(y2))
			if first {
				lx, ly, first = mx, (y1+y2)/2, false
			}
			if k != e[1] {
				x1, y1 = x2+W, y2
				seg += " L" + f(x1) + "," + f(y1)
			}
		}
		cls := "g-edge"
		if n == emax {
			cls += " max"
		}
		fmt.Fprintf(&b, `<path class="%s" d="%s" stroke-width="%.1f"/><text class="g-elabel" x="%s" y="%s" text-anchor="middle">%s</text>`,
			cls, seg, 2+6*float64(n)/float64(emax), f(lx), f(ly+4), fmt.Sprintf(tr(lang, "g_edge"), n))
	}
	for _, a := range nodeOrder {
		x, y := pos[a][0], pos[a][1]
		nm := name(a)
		short := nm
		if r := []rune(nm); len(r) > 22 {
			short = string(r[:21]) + ".."
		}
		cls := "g-node"
		if origins[a] {
			cls += " origin"
		}
		last := ""
		if n, ok := lasts[a]; ok {
			cls += " last"
			last = fmt.Sprintf(`<rect class="g-last" x="%s" y="-10" width="78" height="20" rx="10"/><text class="g-lastt" x="%s" y="4" text-anchor="middle">%s</text>`,
				f(W-86), f(W-47), fmt.Sprintf(tr(lang, "g_recv"), n))
		}
		label := a
		href := "#"
		if _, err := strconv.ParseUint(a, 10, 32); err == nil {
			label, href = "AS"+a, "https://bgp.tools/as/"+a
		}
		fmt.Fprintf(&b, `<a href="%s" target="_blank" rel="noopener"><g class="%s" transform="translate(%s,%s)"><title>%s %s</title>`+
			`<rect width="%s" height="%s" rx="10"/><text class="g-as" x="12" y="20">%s</text><text class="g-sub" x="12" y="37">%s</text>`+
			`<text class="g-sub" x="12" y="54">%s</text>%s</g></a>`,
			href, cls, f(x), f(y), html.EscapeString(label), html.EscapeString(nm), f(W), f(H), html.EscapeString(label), html.EscapeString(short),
			html.EscapeString(fmt.Sprintf(tr(lang, "g_seen"), hop(col[a]), nodes[a])), last)
	}
	b.WriteString("</svg>")
	return template.HTML(b.String())
}
