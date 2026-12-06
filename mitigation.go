// SPDX-License-Identifier: Apache-2.0

package main

// mitigation.go : 하이제킹 응급 조치 (하이제킹 prefix 보다 상세한 대역을 우리가 광고하는 라우터 설정).
// 장비 / 정책 이름 / next-hop 은 내부 값이라 코드에 두지 않고 틀 파일로 : [http] mitigation_dir 의 category<n>.tmpl (n = 감시 대역 구분 번호, Go text/template).
// 운영 틀 = data/etc/mitigation (git 밖, 기존 nms hijack.py Mitigation 과 같은 글), 예 = deploy/mitigation.example.tmpl
//
// 틀 값 : .Prefix "1.2.3.0/24", .Len 24, .Halves = 반으로 나눈 두 대역 (/32 면 [자기, 자기] : 기존과 같음)
// 틀 함수 : join (목록, 사이 글)
// 틀 결과 = 줄 단위 작은 표시 :
//   #title 카드 제목          #p 설명 한 줄 (여러 번 = 여러 줄, #b 로 시작하면 굵게)
//   #cfg 이름 ... #end        설정 글 (그대로 보임, 누르면 모두 고름)
// IPv4 만 (기존과 같음).

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
)

// mitigBlock : 화면 조각 하나 (Kind = p / b / cfg)
type mitigBlock struct {
	Kind, Name, Text string
}

// mitigCard : 한 구분의 응급 조치
type mitigCard struct {
	Title  string
	Blocks []mitigBlock
}

// halves : prefix 를 반으로 (기존 ip_net.subnets(), /32 면 자기 둘)
func halves(p netip.Prefix) []string {
	if p.Bits() >= 32 {
		return []string{p.String(), p.String()}
	}
	a := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	hi := p.Addr().As4()
	n := uint32(hi[0])<<24 | uint32(hi[1])<<16 | uint32(hi[2])<<8 | uint32(hi[3])
	n |= 1 << (31 - p.Bits())
	b := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), p.Bits()+1)
	return []string{a.String(), b.String()}
}

// mitigation : 구분 (cat) 의 틀로 응급 조치 (틀이 없거나 IPv6 면 nil)
func mitigation(dir string, cat int, p netip.Prefix) (*mitigCard, error) {
	if dir == "" || !p.Addr().Is4() {
		return nil, nil
	}
	file := filepath.Join(dir, "category"+strconv.Itoa(cat)+".tmpl")
	src, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := template.New(filepath.Base(file)).Funcs(template.FuncMap{"join": strings.Join}).Parse(string(src))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	data := map[string]any{"Prefix": p.String(), "Len": p.Bits(), "Halves": halves(p)}
	if err := t.Execute(&out, data); err != nil {
		return nil, err
	}
	return parseMitig(out.String())
}

// parseMitig : 틀 결과 -> 카드
func parseMitig(s string) (*mitigCard, error) {
	c := &mitigCard{}
	var cfg *mitigBlock
	for _, line := range strings.Split(s, "\n") {
		if cfg != nil {
			if strings.TrimSpace(line) == "#end" {
				cfg.Text = strings.TrimRight(cfg.Text, "\n") + "\n"
				c.Blocks = append(c.Blocks, *cfg)
				cfg = nil
			} else {
				cfg.Text += line + "\n"
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "#title "):
			c.Title = strings.TrimSpace(line[7:])
		case strings.HasPrefix(line, "#p "):
			c.Blocks = append(c.Blocks, mitigBlock{Kind: "p", Text: strings.TrimSpace(line[3:])})
		case strings.HasPrefix(line, "#b "):
			c.Blocks = append(c.Blocks, mitigBlock{Kind: "b", Text: strings.TrimSpace(line[3:])})
		case strings.HasPrefix(line, "#cfg"):
			cfg = &mitigBlock{Kind: "cfg", Name: strings.TrimSpace(line[4:])}
		case strings.TrimSpace(line) == "":
		default:
			return nil, fmt.Errorf("unknown line in template result : %q", line)
		}
	}
	if cfg != nil {
		return nil, fmt.Errorf("#cfg %s has no #end", cfg.Name)
	}
	return c, nil
}
