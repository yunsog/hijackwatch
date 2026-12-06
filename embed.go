// SPDX-License-Identifier: Apache-2.0

package main

// embed.go : 대시보드 바깥 화면 카드 (12-01 사용자 : 옛 Kibana 카드를 일반화). 무엇을 보일지는 모두 설정 [dashboard] 에.
//
//   [dashboard]
//   embed.<키>.url      = https://...      iframe 주소 (그대로 씀, 코드는 주소를 고치지 않음)
//   embed.<키>.title    = 카드 제목         (없으면 키)
//   embed.<키>.title_en = 영어 화면 제목    (없으면 제목 그대로)
//   embed.<키>.link     = https://...      제목 오른쪽 "새 창" 단추 (없으면 단추 없음)
//   embed.<키>.height   = 180              보이는 높이 px (기본 180, 50 ~ 2000)
//   embed.<키>.cut      = 0                iframe 위를 잘라 숨길 px (0 ~ 400, 바깥 화면 머리 칸 숨기기)
//   embed.<키>.role     = viewer           이 역할 이상만 보임 (guest / viewer / operator / admin, 기본 viewer)
// 카드 순서 = 설정에 처음 나온 순서. url 이 없는 카드는 시작하지 않음 (설정 오류).

import (
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// EmbedDef : 카드 하나
type EmbedDef struct {
	Key, Title, TitleEN string
	URL, Link           template.URL // 설정에 적은 주소 (http / https 만 받음)
	Height, Cut         int
	Role                Role
}

// setEmbed : [dashboard] embed.<키>.<칸> = value
func (c *Config) setEmbed(rest, val string) error {
	key, field, ok := strings.Cut(rest, ".")
	if !ok || key == "" || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return fmt.Errorf("embed.<lowercase letters / digits / ->.<url / title / title_en / link / height / cut / role> = value")
	}
	i := slices.IndexFunc(c.Embeds, func(e EmbedDef) bool { return e.Key == key })
	if i < 0 {
		c.Embeds = append(c.Embeds, EmbedDef{Key: key, Height: 180, Role: roleViewer})
		i = len(c.Embeds) - 1
	}
	e := &c.Embeds[i]
	switch field {
	case "url", "link":
		if !strings.HasPrefix(val, "https://") && !strings.HasPrefix(val, "http://") {
			return fmt.Errorf("address must be http:// or https://")
		}
		if field == "url" {
			e.URL = template.URL(val)
		} else {
			e.Link = template.URL(val)
		}
	case "title":
		e.Title = val
	case "title_en":
		e.TitleEN = val
	case "height", "cut":
		n, err := strconv.Atoi(val)
		lo, hi := 50, 2000
		if field == "cut" {
			lo, hi = 0, 400
		}
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("%d ~ %d", lo, hi)
		}
		if field == "height" {
			e.Height = n
		} else {
			e.Cut = n
		}
	case "role":
		i := slices.Index(roleNames, val)
		if i < 0 {
			return fmt.Errorf("guest / viewer / operator / admin")
		}
		e.Role = Role(i)
	default:
		return errUnknownKey
	}
	return nil
}

// checkEmbeds : 다 읽은 뒤 = 카드마다 url 이 있어야
func (c *Config) checkEmbeds() error {
	for i := range c.Embeds {
		e := &c.Embeds[i]
		if e.URL == "" {
			return fmt.Errorf("[dashboard] embed.%s.url is missing", e.Key)
		}
		if e.Title == "" {
			e.Title = e.Key
		}
	}
	return nil
}

// embedsFor : 이 사람에게 보일 카드 (역할 이상). 로그인을 쓰지 않으면 누구나 Admin 이라 모두
func (d *daemon) embedsFor(r *http.Request) []EmbedDef {
	me, en := d.who(r), d.lang(r) == "en"
	var out []EmbedDef
	for _, e := range d.cfg.Embeds {
		if me.Role >= e.Role {
			if en && e.TitleEN != "" { // English 화면 = title_en (복사본만 바꿈)
				e.Title = e.TitleEN
			}
			out = append(out, e)
		}
	}
	return out
}
