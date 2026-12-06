// SPDX-License-Identifier: Apache-2.0

package main

// irrfetch.go : IRR 덤프 받기 (하루 한 번) + 받아 둔 파일에서 표 만들기
//
// 파일 = <irr.dir>/<source 이름>/<주소의 파일 이름> (예 data/irr/RIPE/ripe.db.route.gz)
// 받기 : 같은 폴더의 .tmp 로 받은 뒤 이름 바꾸기 (받는 중에 끊겨도 직전 파일이 남음).
//        새 파일이 직전 것의 절반보다 작으면 바꾸지 않음 (덤프가 잘못 만들어진 날 표가 비지 않게)
// 읽기 : .gz 면 풀면서. source 하나가 실패해도 나머지는 씀 (그 source 는 빠졌다고 알림)

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	irrMaxFile     = 2 << 30          // 덤프 하나 최대 (압축된 채로)
	irrTimeout     = 30 * time.Minute // 덤프 하나 받기 시간 상한
	irrShrinkRatio = 0.5              // 새 파일 / 직전 파일 이 이것보다 작으면 바꾸지 않음
)

// irrFile : source 의 주소 하나 -> 받아 둘 파일 경로
func irrFile(dir string, s IRRSource, rawURL string) string {
	return filepath.Join(dir, s.Name, path.Base(rawURL))
}

// FetchIRR : 모든 source 의 덤프를 받음. 실패한 것은 오류 목록으로 (나머지는 계속)
func FetchIRR(dir string, src []IRRSource, logf func(string, ...any)) []error {
	var errs []error
	for _, s := range src {
		for _, u := range s.URLs {
			t0 := time.Now()
			n, err := fetchOne(u, irrFile(dir, s, u))
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s : %w", s.Name, u, err))
				continue
			}
			logf("IRR %s : %s %d bytes, %.1f s", s.Name, path.Base(u), n, time.Since(t0).Seconds())
		}
	}
	return errs
}

// fetchOne : 주소 하나를 파일로 (http(s) / ftp)
func fetchOne(rawURL, file string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return 0, err
	}
	tmp := file + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp) // 이름을 바꾼 뒤면 없는 파일 (무시)
	var n int64
	if strings.HasPrefix(rawURL, "ftp://") {
		n, err = ftpGet(rawURL, f, irrMaxFile, irrTimeout)
	} else {
		n, err = httpGet(rawURL, f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if old, e := os.Stat(file); e == nil && float64(n) < float64(old.Size())*irrShrinkRatio {
		return n, fmt.Errorf("new file %d bytes < half of previous %d : not replacing", n, old.Size())
	}
	return n, os.Rename(tmp, file)
}

// httpGet : http(s) 주소를 w 로
func httpGet(rawURL string, w io.Writer) (int64, error) {
	cl := &http.Client{Timeout: irrTimeout}
	resp, err := cl.Get(rawURL)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s", resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, irrMaxFile+1))
	if err == nil && n > irrMaxFile {
		err = fmt.Errorf("exceeds size limit of %d bytes", irrMaxFile)
	}
	return n, err
}

// LoadIRR : 받아 둔 파일들로 표를 만듦. 읽지 못한 파일은 오류 목록으로
func LoadIRR(dir string, src []IRRSource) (*IRR, []error) {
	x := NewIRR(src)
	var errs []error
	for si, s := range src {
		for _, u := range s.URLs {
			if err := loadIRRFile(x, irrFile(dir, s, u), si); err != nil {
				errs = append(errs, fmt.Errorf("%s : %w", s.Name, err))
			}
		}
	}
	return x, errs
}

// loadIRRFile : 파일 하나 (.gz 면 풀면서)
func loadIRRFile(x *IRR, file string, si int) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(file, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("%s : %w", file, err)
		}
		defer z.Close()
		r = z
	}
	return x.LoadRPSL(r, si)
}
