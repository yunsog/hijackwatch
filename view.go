// SPDX-License-Identifier: Apache-2.0

package main

// view.go : 화면 (view) = 계정마다 대시보드 / 왼쪽 메뉴의 구분 순서.
//   Guest = [auth] guest 의 구분, Operator = 그룹 ([auth] group.<키>) 의 구분만 = 화면이 그것으로 정해짐.
//   Admin / Viewer (그리고 로그인을 쓰지 않을 때) = 전체 = 이름 있는 구분 모두 번호 순 + 국제.
// 12-01 사용자 : 화면 위 고르기 단추 ([view] view.<키>, 주소 ?view=) 를 없앰 = 계정으로 정해짐. 설정에 남은 [view] 는 모르는 키로 건너뜀.
// 바뀌는 것 = 대시보드 구분 줄 / 상태 띠 건수 / 소리 기본 + 왼쪽 메뉴.

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// ViewDef : 화면 하나
type ViewDef struct {
	Key   string // 그룹 키 (영문 소문자 / 숫자 / -), Guest = guest
	Name  string // 이름
	Cats  []int  // 구분 순서
	World bool   // 국제 줄 (대시보드 맨 아래 + 메뉴)
}

// setGroup : [auth] group.<키> = 이름 : 구분, .. (화면 정의와 같은 꼴)
func (c *Config) setGroup(key, val string) error {
	if key == "" || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || len(key) > 32 {
		return fmt.Errorf("group.<lowercase letters / digits / -> = name : category, ..")
	}
	name, list, ok := strings.Cut(val, ":")
	if name = strings.TrimSpace(name); !ok || name == "" {
		return fmt.Errorf("value = name : category number, .. (world = international)")
	}
	v := ViewDef{Key: key, Name: name}
	if err := v.setCats(list); err != nil {
		return err
	}
	c.Groups = append(c.Groups, v)
	return nil
}

// group : 키의 Operator 그룹 (없으면 nil)
func (c *Config) group(key string) *ViewDef {
	for i := range c.Groups {
		if c.Groups[i].Key == key {
			return &c.Groups[i]
		}
	}
	return nil
}

// groupKeys : 그룹 키 (설정 순서)
func (c *Config) groupKeys() []string {
	out := make([]string, len(c.Groups))
	for i, g := range c.Groups {
		out[i] = g.Key
	}
	return out
}

// setCats : 구분 번호 목록 (쉼표, world = 국제 줄)
func (v *ViewDef) setCats(list string) error {
	for _, x := range splitList(list) {
		if x == "world" {
			if v.World {
				return fmt.Errorf("world given twice")
			}
			v.World = true
			continue
		}
		n, err := strconv.Atoi(x)
		if err != nil || n < 0 {
			return fmt.Errorf("category number %q", x)
		}
		if slices.Contains(v.Cats, n) {
			return fmt.Errorf("category %d given twice", n)
		}
		v.Cats = append(v.Cats, n)
	}
	if len(v.Cats) == 0 && !v.World {
		return fmt.Errorf("no category")
	}
	return nil
}

// checkViewDefs : 다 읽은 뒤 = Guest / 그룹의 구분 번호는 category.<n> 에 있어야
func (c *Config) checkViewDefs() error {
	if c.Guest != nil {
		for _, n := range c.Guest.Cats {
			if c.CategoryNames[n] == "" {
				return fmt.Errorf("[auth] guest : category %d has no name ([http] category.%d)", n, n)
			}
		}
	}
	for _, g := range c.Groups {
		for _, n := range g.Cats {
			if c.CategoryNames[n] == "" {
				return fmt.Errorf("[auth] group.%s : category %d has no name ([http] category.%d)", g.Key, n, n)
			}
		}
	}
	if c.AuthOn && c.DB.Host == "" {
		return fmt.Errorf("[auth] enable = true needs [db] host (accounts = DB account table)")
	}
	return nil
}

// viewOf : 요청의 화면 = 구분이 정해진 사람 (Guest = [auth] guest, Operator = 그룹) 은 그 구분, 아니면 nil = 전체
func (d *daemon) viewOf(r *http.Request) *ViewDef {
	if r == nil {
		return nil
	}
	return d.who(r).Scope
}

// navOf : 왼쪽 메뉴 / 대시보드의 구분 순서. 화면이 있으면 그 순서, 없으면 이름 있는 구분 모두 번호 순
func (d *daemon) navOf(v *ViewDef, lang string) []webNav {
	if v == nil {
		return d.navCategories(lang)
	}
	out := make([]webNav, 0, len(v.Cats))
	for _, n := range v.Cats {
		out = append(out, webNav{n, d.categoryName(n, lang)})
	}
	return out
}

// spkKey : 브라우저에 남기는 스피커 선택의 localStorage 키 (화면마다 따로, 전체 = 전과 같은 hw-spk)
func (d *daemon) spkKey(v *ViewDef) string {
	if v == nil {
		return "hw-spk"
	}
	return "hw-spk:" + v.Key
}

// viewRows : 대시보드 구분 줄을 화면의 구분만, 화면 순서대로 (국제는 화면에 있으면 맨 아래)
func viewRows(list []webCatRow, v *ViewDef) []webCatRow {
	out := make([]webCatRow, 0, len(v.Cats)+1)
	for _, n := range v.Cats {
		for _, row := range list {
			if !row.World && row.Category == n {
				out = append(out, row)
			}
		}
	}
	if v.World {
		for _, row := range list {
			if row.World {
				out = append(out, row)
			}
		}
	}
	return out
}
