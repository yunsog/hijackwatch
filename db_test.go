// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 건 -> DB 칸 값 : 열린 건은 time_end NULL, 닫힌 건은 BMP 시각 (UTC), 칸 수 = dbCols
func TestDBArgs(t *testing.T) {
	e := Event{ID: 7, Prefix: netip.MustParsePrefix("2001:db8::/32"), Router: mustAddr("192.0.2.1"), Peer: mustAddr("198.51.100.1"),
		PeerAS: 64501, Origin: 64509, Path: " 64501 64509", Score: 180, Level: "high", Watch: true,
		WatchPrefix: netip.MustParsePrefix("2001:db8::/32"), WatchAS: 64500, WatchDescr: "우리", WatchCategory: 3,
		Reasons: []string{"가", "나"}, First: "2026-11-24 01:02:03.000000", Last: "2026-11-24 01:05:00.000000"}
	a := dbArgs(dbRow{e: e, router: "R1"})
	if len(a) != len(dbCols) {
		t.Fatalf("칸 수 %d / %d", len(a), len(dbCols))
	}
	col := func(name string) any {
		for i, c := range dbCols {
			if c == name {
				return a[i]
			}
		}
		t.Fatalf("칸 %s 없음", name)
		return nil
	}
	if col("family") != 6 || col("plen") != 32 || col("path") != "64501 64509" || col("reasons") != "가\n나" || col("time_end") != nil {
		t.Errorf("열린 건 : %v", a)
	}
	if ft := col("time_first").(time.Time); !ft.Equal(time.Date(2026, 11, 24, 1, 2, 3, 0, time.UTC)) {
		t.Errorf("time_first %v", ft)
	}
	e.End, e.EndWhy = "2026-11-24 02:00:00.000000", "del"
	a = dbArgs(dbRow{e: e})
	if et, ok := col("time_end").(time.Time); !ok || et.Hour() != 2 || col("end_why") != "del" {
		t.Errorf("닫힌 건 : %v", a)
	}
	e.End = "" // 시각 없이 닫힘 = 지금
	a = dbArgs(dbRow{e: e})
	if _, ok := col("time_end").(time.Time); !ok {
		t.Errorf("시각 없는 닫힘 : %v", col("time_end"))
	}
	if cut("가나다라", 2) != "가나" || cut("ab", 5) != "ab" {
		t.Error("cut")
	}
}

// [db] 설정
func TestDBConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.conf")
	os.WriteFile(p, []byte("[db]\nhost = db.example\npassword_file = /x/db.pass\nkeep = 30d\n"), 0o644)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DB.Host != "db.example" || c.DB.Name != "hijackwatch" || c.DB.User != "hijackwatch" || c.DB.Keep != 30*24*time.Hour {
		t.Errorf("%+v", c.DB)
	}
	os.WriteFile(p, []byte("[db]\nkeep = 1h\n"), 0o644)
	if _, err := LoadConfig(p); err == nil {
		t.Error("keep 1h 가 통과")
	}
}

// 채널이 차면 버리고 다시 맞추기 표시 (main 은 막히지 않음)
func TestDBWriterDrop(t *testing.T) {
	w := &dbWriter{ch: make(chan dbRow, 1), syncCh: make(chan dbSyncReq, 1)}
	w.add(dbRow{})
	w.add(dbRow{})
	if s := w.Stat(); s.Drop != 1 || s.Queue != 1 || !w.needSync.Load() {
		t.Errorf("%+v sync=%v", s, w.needSync.Load())
	}
	w.requestSync(dbSyncReq{})
	w.needSync.Store(false)
	w.requestSync(dbSyncReq{}) // 하나 기다리는 중 = 다음에
	if !w.needSync.Load() {
		t.Error("두 번째 맞추기 요청")
	}
}
