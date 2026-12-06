// SPDX-License-Identifier: Apache-2.0

package main

// weblogo.go : 로고 (부엉이 표지, docs/logo = tools/make_logo.py 가 만듦) 를 웹 화면에 줌.
// 왼쪽 위 = logo.svg, 브라우저 탭 = favicon.svg (둘 다 어두운 배경용 = 크림 테두리라 밝은 탭에서도 보임),
// /favicon.ico = 64 px PNG (바로 5004 로 볼 때 브라우저가 먼저 찾는 주소)

import (
	_ "embed"
	"net/http"
)

//go:embed docs/logo/hijackwatch_mark_dark.svg
var logoSVG []byte

//go:embed docs/logo/hijackwatch_mark_64.png
var logoPNG []byte

// webLogo : GET /logo.svg, /favicon.svg (화면은 상대 주소로 부름 = 앞단 /hijack/ 아래에서도 맞음)
func webLogo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=86400")
	w.Write(logoSVG)
}

// webFavicon : GET /favicon.ico (PNG 그대로, 브라우저는 내용으로 알아봄)
func webFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "max-age=86400")
	w.Write(logoPNG)
}
