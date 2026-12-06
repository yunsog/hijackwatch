// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// DB 사본 쓰기 -> 읽기 (같은 prefix 줄 순서 = id 순서), initialWatch 가 사본을 먼저 씀
func TestWatchCopy(t *testing.T) {
	dir := t.TempDir()
	w := &Watch{}
	for _, e := range []WatchEntry{
		{Prefix: mustPrefix("10.0.0.0/8"), AS: 2, Category: 7, Descr: "뒤\t탭", Line: 9},
		{Prefix: mustPrefix("10.0.0.0/8"), AS: 1, Category: 7, Descr: "앞", Line: 3},
	} {
		w.reg.Add(e.Prefix, e)
	}
	w.white.Add(mustPrefix("10.1.0.0/16"), WatchEntry{Prefix: mustPrefix("10.1.0.0/16"), AS: 5, Category: 7, Line: 4})
	if err := saveWatchCopy(w, filepath.Join(dir, watchCopyName)); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{StateDir: dir, WatchFile: filepath.Join(dir, "없음.tsv")}
	if _, _, err := initialWatch(cfg); err == nil {
		t.Error("DB 를 안 쓰면 파일 ([watch] file) 이어야 함")
	}
	cfg.DB.Host = "db"
	got, from, err := initialWatch(cfg)
	if err != nil || !strings.HasSuffix(from, watchCopyName) {
		t.Fatalf("%v %s", err, from)
	}
	if nr, nw := got.Counts(); nr != 2 || nw != 1 {
		t.Errorf("수 %d %d", nr, nw)
	}
	e, found, allowed := got.Match(mustPrefix("10.2.0.0/16"), 9, " 9")
	if !found || allowed || e.Descr != "앞" {
		t.Errorf("앞 줄 순서 : %+v", e)
	}
	if _, _, ok := got.Match(mustPrefix("10.2.0.0/16"), 2, " 2"); !ok {
		t.Error("뒤 줄 AS 2 허용 안 됨")
	}
}

func TestSettingsValues(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망", 7: "국내"}
	d := &daemon{cfg: j.cfg, j: j}
	ok := url.Values{"wkind": {"reg"}, "prefix": {"10.0.0.1/8"}, "asn": {"AS64496"}, "wcat": {"7"}, "descr": {" 가\t나\n다 "}}
	kind, p, as, cat, descr, msg := d.settingsValues(ok, "ko")
	if msg != "" || kind != "reg" || p.String() != "10.0.0.0/8" || as != 64496 || cat != 7 || descr != "가 나 다" {
		t.Fatalf("%s %v %d %d %q %q", kind, p, as, cat, descr, msg)
	}
	for k, v := range map[string]string{"wkind": "x", "prefix": "10.0.0.0", "asn": "AS", "wcat": "3"} {
		bad := url.Values{}
		for a, b := range ok {
			bad[a] = b
		}
		bad.Set(k, v)
		if _, _, _, _, _, msg := d.settingsValues(bad, "ko"); !strings.HasPrefix(msg, "잘못") {
			t.Errorf("%s=%s : %q", k, v, msg)
		}
	}
}

func TestSettingsQuery(t *testing.T) {
	post := url.Values{"action": {"delete"}, "f_kind": {"white"}, "f_cat": {"7"}, "f_q": {"1.2.3.4"}}
	if s := settingsQuery(post, ""); s != "cat=7&kind=white&q=1.2.3.4" {
		t.Errorf("POST : %s", s)
	}
	if s := settingsQuery(url.Values{"v": {"6"}}, "2"); s != "kind=reg&p=2&v=6" {
		t.Errorf("GET : %s", s)
	}
}

// DB 없이 : 화면은 뜨고 안내, 바꾸기는 실패 글로 돌려보냄 (PRG)
func TestWebSettingsNoDB(t *testing.T) {
	j := testJudge(t)
	j.cfg.CategoryNames = map[int]string{1: "우리망"}
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	h := d.apiHandler()
	r := httptest.NewRequest("GET", "/settings", nil)
	r.RemoteAddr = "127.0.0.1:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	if w.Code != 200 || !strings.Contains(string(b), "DB 를 쓰지 않아") || !strings.Contains(string(b), `href="/settings"`) {
		t.Errorf("GET %d", w.Code)
	}
	r = httptest.NewRequest("POST", "/settings", strings.NewReader("action=delete&id=1&f_kind=white"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "127.0.0.1:1"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if loc := w.Header().Get("Location"); w.Code != 303 || !strings.HasPrefix(loc, "settings?kind=white&msg=") {
		t.Errorf("POST %d %s", w.Code, loc)
	}
}

// 실제 DB (HJW_TEST_DB = 설정 파일, [db] name 은 hijackwatch_test 로 바꿔 씀). 표를 만들고 끝나면 지움
func TestWatchRowsDB(t *testing.T) {
	conf := os.Getenv("HJW_TEST_DB")
	if conf == "" {
		t.Skip("HJW_TEST_DB 없음")
	}
	cfg, err := LoadConfig(conf)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB.Name = "hijackwatch_test"
	db, err := openDB(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for _, s := range []string{watchSchema, watchLogSchema} {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	defer db.ExecContext(ctx, "DROP TABLE watch_list, watch_log")
	p := mustPrefix("10.0.0.0/8")
	if err := addWatchRow(db, "reg", p, 1, 7, "가", "시험"); err != nil {
		t.Fatal(err)
	}
	if err := addWatchRow(db, "reg", p, 1, 7, "가", "시험"); err == nil || !strings.Contains(err.Error(), "Duplicate") {
		t.Errorf("같은 줄 : %v", err)
	}
	rows, total, err := listWatchRows(ctx, db, watchFilter{Kind: "reg", Cat: 7, Fam: 4, Limit: 10})
	if err != nil || total != 1 || rows[0].Prefix != "10.0.0.0/8" {
		t.Fatalf("%v %d %v", rows, total, err)
	}
	id := rows[0].ID
	if err := updateWatchRow(db, id, mustPrefix("10.1.0.0/16"), 2, 7, "나", "시험"); err != nil {
		t.Fatal(err)
	}
	if r, _ := watchRowByID(ctx, db, id); r.Prefix != "10.1.0.0/16" || r.AS != 2 || r.Descr != "나" {
		t.Errorf("고침 : %+v", r)
	}
	for _, f := range []watchFilter{{AS: 2, Limit: 10}, {Text: "나", Limit: 10}, {Text: "10.1", Limit: 10}, {IDs: []uint32{id}, Limit: 10}} {
		if _, n, err := listWatchRows(ctx, db, f); err != nil || n != 1 {
			t.Errorf("찾기 %+v : %d %v", f, n, err)
		}
	}
	if _, n, _ := listWatchRows(ctx, db, watchFilter{IDs: []uint32{}, Limit: 10}); n != 0 {
		t.Errorf("빈 IDs : %d", n)
	}
	if c, err := watchCounts(ctx, db); err != nil || c["reg"][7] != 1 {
		t.Errorf("셈 %v %v", c, err)
	}
	if old, err := delWatchRow(db, id, "시험"); err != nil || old.AS != 2 {
		t.Errorf("지움 %+v %v", old, err)
	}
	logs, err := recentWatchLog(ctx, db, 10)
	if err != nil || len(logs) != 3 || logs[0].Action != "delete" || logs[1].Action != "update" || !strings.Contains(logs[1].Descr, "전 : 10.0.0.0/8 AS1") {
		t.Errorf("기록 %+v %v", logs, err)
	}
}

// 목록 화면 틀 (DB 없이 값만 채워 그림)
func TestSettingsTemplate(t *testing.T) {
	var b strings.Builder
	data := map[string]any{
		"Title": "설정", "Nav": []webNav{{1, "우리망"}, {7, "국내"}}, "Active": "set", "Write": true,
		"CatRows": []settingsCatRow{{1, "우리망", 2, 3}, {3, "구분 3", 0, 1}}, "RegSum": 2, "WhiteSum": 4,
		"CatNames": map[int]string{1: "우리망", 7: "국내"},
		"Rows":     []watchRow{{ID: 5, Kind: "reg", Prefix: "10.0.0.0/8", AS: 64496, Cat: 7, Descr: "가", Time: "2026-11-25 19:00", Who: "127.0.0.1"}},
		"Names":    map[uint32]string{64496: "EXNET"}, "Total": 1, "Page": 1, "Pages": 1,
		"Logs": []watchLogRow{{Time: "2026-11-25 19:00:00", Action: "add", Kind: "reg", Prefix: "10.0.0.0/8", AS: 64496, Cat: 3}},
		"Kind": "reg", "Cat": 7, "V": "", "Q": "", "Self": "settings?kind=reg&cat=7",
		"Form": settingsForm{ID: 5, Kind: "reg", Prefix: "10.0.0.0/8", AS: "64496", Cat: 7, Descr: "가"},
	}
	if err := webTmpl.ExecuteTemplate(&b, "settings", data); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"고치기 #5", `value="update"`, ">EXNET<", ">국내<", "구분 3", "edit=5", "지울까요?"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("%q 없음", w)
		}
	}
}

// 감시 목록이 바뀌면 열린 건도 (구분을 옮김 / 등록이 맞게 됨 = 닫음)
func TestRewatch(t *testing.T) {
	j := testJudge(t)
	d := &daemon{cfg: j.cfg, j: j, es: NewEvents()}
	buf := make([]string, 0, maxFields)
	r, _ := ParseRoute(mkLine(map[int]string{16: "64509", 14: " 64502 64509"}), buf) // 203.0.113.0/24 AS64509 = 우리 (64501) 대역 탈취
	v := j.Check(&r)
	d.es.Route(&r, &v)
	var e *Event
	for _, x := range d.es.open {
		e = x
	}
	if e == nil || !e.Watch || e.WatchCategory != 1 {
		t.Fatalf("처음 : %+v", e)
	}
	w := &Watch{} // 같은 대역을 구분 3 으로 옮김
	w.reg.Add(mustPrefix("203.0.113.0/24"), WatchEntry{Prefix: mustPrefix("203.0.113.0/24"), AS: 64501, Category: 3, Descr: "옮김"})
	d.j.watch = w
	if mv, cl := d.rewatch(); mv != 1 || cl != 0 || e.WatchCategory != 3 || !strings.Contains(strings.Join(e.Reasons, "|"), "Watch-range violation 203.0.113.0/24 (AS64501, 옮김) but origin AS64509") {
		t.Fatalf("옮김 : %d %d %+v", mv, cl, e)
	}
	if mv, cl := d.rewatch(); mv != 0 || cl != 0 {
		t.Errorf("두 번째는 바뀔 것 없음 : %d %d", mv, cl)
	}
	w.reg.Add(mustPrefix("203.0.113.0/24"), WatchEntry{Prefix: mustPrefix("203.0.113.0/24"), AS: 64509, Category: 3}) // 이 origin 도 허용
	if _, cl := d.rewatch(); cl != 1 || d.es.Len() != 0 || e.EndWhy != "watch" {
		t.Errorf("닫음 : %d %d %q", cl, d.es.Len(), e.EndWhy)
	}
}
