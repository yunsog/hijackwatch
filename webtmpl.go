// SPDX-License-Identifier: Apache-2.0

package main

// webtmpl.go : 웹 화면 틀 (web.go 가 씀). 색은 :root 변수 하나에서 (어두운 화면 = prefers-color-scheme,
// 화면 위 Day / Night 단추로 고르면 <html data-theme> 가 우선 = 브라우저 localStorage hw-theme).
// 모양 = nms 화면과 같은 말씨 (푸른 회색 바탕, 흰 카드, 짙은 남색 메뉴, 초록 정상 / 빨강 경보 띠).

const webCSS = `{{define "css"}}
:root{
 --bg:#f4f6fa;--surface:#fff;--surface-alt:#f8fafc;--hover:#f5f8ff;--border:#e5e9f0;--border-dark:#d3dae4;
 --text:#0f172a;--text2:#475569;--muted:#64748b;--primary:#2563eb;--primary-bg:#eff6ff;
 --ok:#16a34a;--ok-bg:#f0fdf4;--ok-line:#bbf7d0;--ok-text:#166534;
 --bad:#dc2626;--bad-bg:#fef2f2;--bad-line:#fecaca;--bad-text:#991b1b;
 --warn:#d97706;--warn-bg:#fffbeb;--warn-line:#fde68a;--warn-text:#92400e;
 --side:#0f1b3d;--side-top:#172554;--side-text:#c3cde0;--side-sub:#8d9bb8;--side-hover:rgba(255,255,255,.07);--side-on:rgba(96,165,250,.22);--side-line:rgba(255,255,255,.10);
 --s1:#2a78d6;--s2:#eb6834;--s3:#1baf7a;--s4:#eda100;--s5:#e87ba4;--s6:#008300;--s7:#6250d6;--s8:#e34948; /* 발생 추이 선 색 (고정 순서) */
 --radius:12px;--radius-s:8px;
 --shadow:0 1px 2px rgba(15,23,42,.04),0 1px 3px rgba(15,23,42,.06);
 --font:"Pretendard Variable",Pretendard,-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans KR","Malgun Gothic",Arial,sans-serif;
 --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
 color-scheme:light;
}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
 --bg:#0b1120;--surface:#111a2e;--surface-alt:#16213a;--hover:#1a2742;--border:#233150;--border-dark:#30406a;
 --text:#e2e8f0;--text2:#aab6c9;--muted:#8291a8;--primary:#60a5fa;--primary-bg:#172554;
 --ok:#22c55e;--ok-bg:#0d2418;--ok-line:#166534;--ok-text:#86efac;
 --bad:#f87171;--bad-bg:#2a1215;--bad-line:#7f1d1d;--bad-text:#fca5a5;
 --warn:#f59e0b;--warn-bg:#2a1f0a;--warn-line:#78350f;--warn-text:#fcd34d;
 --side:#070d1f;--side-top:#0c1530;
 --s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#c98500;--s5:#d55181;--s6:#008300;--s7:#9085e9;--s8:#e66767;
 --shadow:0 1px 2px rgba(0,0,0,.3);
 color-scheme:dark;
}}
:root[data-theme=dark]{
 --bg:#0b1120;--surface:#111a2e;--surface-alt:#16213a;--hover:#1a2742;--border:#233150;--border-dark:#30406a;
 --text:#e2e8f0;--text2:#aab6c9;--muted:#8291a8;--primary:#60a5fa;--primary-bg:#172554;
 --ok:#22c55e;--ok-bg:#0d2418;--ok-line:#166534;--ok-text:#86efac;
 --bad:#f87171;--bad-bg:#2a1215;--bad-line:#7f1d1d;--bad-text:#fca5a5;
 --warn:#f59e0b;--warn-bg:#2a1f0a;--warn-line:#78350f;--warn-text:#fcd34d;
 --side:#070d1f;--side-top:#0c1530;
 --s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#c98500;--s5:#d55181;--s6:#008300;--s7:#9085e9;--s8:#e66767;
 --shadow:0 1px 2px rgba(0,0,0,.3);
 color-scheme:dark;
}
:root[data-theme=light]{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 var(--font);-webkit-font-smoothing:antialiased}
a{color:var(--primary);text-decoration:none}a:hover{text-decoration:underline}
.ic{width:18px;height:18px;flex:none;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.app{display:grid;grid-template-columns:232px 1fr;min-height:100vh}

/* 왼쪽 메뉴 */
.side{position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;flex-direction:column;gap:2px;padding:14px 12px;
 background:linear-gradient(180deg,var(--side-top),var(--side) 220px);color:var(--side-text)}
.side-head{display:flex;align-items:center;padding:4px 0 14px 8px;margin-bottom:6px;border-bottom:1px solid var(--side-line)}
.brand{display:flex;align-items:center;gap:10px;min-width:0;color:#fff}
.brand:hover{text-decoration:none}
.logo{display:block;width:38px;height:38px;flex:none}
.brand b{display:block;font-size:15px;letter-spacing:-.01em}.brand small{display:block;font-size:11.5px;color:var(--side-sub)}
.nav-h{margin:14px 8px 4px;font-size:11.5px;font-weight:600;letter-spacing:.04em;color:var(--side-sub)}
.nav-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;color:var(--side-text);font-weight:500}
.nav-item:hover{background:var(--side-hover);color:#fff;text-decoration:none}
.nav-item.on{background:var(--side-on);color:#fff}
.nav-lv{display:flex;align-items:center;gap:4px;padding:5px 6px 5px 10px;border-radius:8px}
.nav-lv:hover{background:var(--side-hover)}
.nav-lv span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nav-lv a{padding:2px 7px;border-radius:6px;font-size:11.5px;font-weight:600;color:var(--side-sub);border:1px solid var(--side-line)}
.nav-lv a:hover{color:#fff;border-color:var(--side-sub);text-decoration:none}
.nav-lv a.on{background:#2563eb;border-color:#2563eb;color:#fff}
.nav-lv a.nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding:0;border:0;font-size:inherit;font-weight:inherit;color:inherit;background:none} /* 구분 이름 = IPv4 + IPv6 화면 (11-27) */
.nav-lv a.nm.on{color:#fff;font-weight:700}
.nav-foot{margin-top:auto;padding:12px 8px 0;border-top:1px solid var(--side-line);font-size:11.5px;color:var(--side-sub)}

/* 왼쪽 메뉴 접기 / 펴기 (nms hijacka 와 같은 꼴, 11-26 사용자). html 의 class 로 :
   side-hidden = 접힘 (넓은 화면, localStorage hw-side 기억), side-peek = 접힌 메뉴 잠깐 보기 (» / 왼쪽 끝 띠에 마우스),
   side-open = 좁은 화면에서 ☰ 로 연 메뉴 (기억 안 함). 접기 단추 (.fold) = 넓은 화면 « (잠깐 보기 중에는 핀 = 고정), 좁은 화면 × */
.fold{display:flex;align-items:center;justify-content:center;flex:none;width:30px;height:30px;margin-left:auto;border:0;border-radius:6px;background:none;color:var(--side-sub);cursor:pointer}
.fold:hover{background:var(--side-hover);color:#fff}
.menu-btn{display:none;align-items:center;justify-content:center;flex:none;width:34px;height:34px;border:1px solid var(--border-dark);border-radius:var(--radius-s);background:var(--surface);color:var(--text2);cursor:pointer}
.menu-btn:hover{color:var(--primary)}
.fold .i-pin,.fold .i-x,.side-edge,.side-back{display:none}
@media (min-width:901px){
 .app{transition:grid-template-columns .25s ease}
 .menu-btn .i-menu{display:none}
 html.side-hidden .app{grid-template-columns:0 1fr}
 html.side-hidden .side{position:fixed;left:0;top:0;bottom:0;z-index:50;width:232px;transform:translateX(-100%);visibility:hidden;transition:transform .25s ease,visibility 0s .25s}
 html.side-hidden .menu-btn{display:flex}
 html.side-hidden.side-peek .side{transform:none;visibility:visible;transition:transform .25s ease,visibility 0s;box-shadow:4px 0 24px rgba(15,23,42,.3)}
 html.side-peek .fold .i-fold{display:none}html.side-peek .fold .i-pin{display:inline}
}
@media (min-width:901px) and (hover:hover){html.side-hidden .side-edge{display:block;position:fixed;top:60px;bottom:0;left:0;width:8px;z-index:40}}

/* 위 제목 */
.main{min-width:0;grid-column:2}
.top{display:flex;align-items:center;gap:12px;min-height:60px;padding:12px 24px;background:var(--surface);border-bottom:1px solid var(--border)}
.top h1{margin:0;font-size:18px;font-weight:700;letter-spacing:-.01em}
.tools{margin-left:auto;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
/* 위 오른쪽 단추 / 글자는 안에서 줄바꿈 안 함 (12-01 사용자, 모바일) */
.tools>*,.tools .btn,.tools button,.who,.who span,.who small{flex:none;white-space:nowrap}
/* 위쪽 고르기 (세그먼트) : 선택지를 모두 보이고 지금 것을 칠함, 다른 쪽을 누르면 바뀜 */
.seg{display:inline-flex;border:1px solid var(--border-dark);border-radius:var(--radius-s);overflow:hidden;background:var(--surface)}
.seg button,.seg a.sw{display:inline-flex;align-items:center;gap:4px;height:30px;padding:0 10px;border:0;border-left:1px solid var(--border-dark);background:none;color:var(--text2);font:600 12.5px var(--font);cursor:pointer}
.seg button:first-child,.seg a.sw:first-child{border-left:0}.seg button:hover,.seg a.sw:hover{color:var(--primary);text-decoration:none}.seg button .ic{width:15px;height:15px;display:inline}
.seg button.on,.seg a.sw.on{background:var(--primary);color:#fff;cursor:default}.seg.snd button.on[data-v=on]{background:var(--bad)}
.seg.snd.wait button.on[data-v=on]{animation:blink 1s step-end infinite}
.tbtn{display:inline-flex;align-items:center;gap:5px;height:30px;padding:0 11px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text2);font:600 12.5px var(--font);cursor:pointer}
.tbtn:hover{border-color:var(--primary);color:var(--primary)}.tbtn .ic{width:15px;height:15px}
.tbtn.on{background:var(--bad);border-color:var(--bad);color:#fff}
/* 구분별 스피커 : .on = 켜짐 */
.spk .ic.i-spk{display:none}.spk.on .ic.i-spk{display:inline}.spk.on .ic.i-spkoff{display:none}
.hj-name{display:inline-flex;align-items:center;gap:6px}
.spk{display:inline-flex;padding:2px;border-radius:6px;cursor:pointer;opacity:.55}.spk .ic{width:16px;height:16px;color:inherit!important}
.spk.on{opacity:1;background:rgba(255,255,255,.25)}.spk:hover{opacity:1;outline:1px solid currentColor}
.content{padding:20px 24px 40px}

/* 상태 띠 / 알림 */
.banner{display:flex;flex-wrap:wrap;align-items:center;gap:6px 12px;margin-bottom:12px;padding:13px 18px;border-radius:var(--radius);
 border:1px solid var(--ok-line);background:var(--ok-bg);color:var(--ok-text);font-size:15px}
.banner .ic{width:22px;height:22px}.banner b{font-size:18px}
.banner.bad{border-color:var(--bad);background:var(--bad-bg);color:var(--bad-text);animation:blink 1.6s ease-in-out infinite}
@keyframes blink{50%{background:var(--bad-line)}}
@media (prefers-reduced-motion:reduce){.banner.bad{animation:none}}
.note{display:flex;align-items:center;gap:8px;margin-bottom:10px;padding:9px 14px;border-radius:var(--radius-s);border:1px solid var(--warn-line);background:var(--warn-bg);color:var(--warn-text)}
.note.bad{border-color:var(--bad-line);background:var(--bad-bg);color:var(--bad-text)}
.note.info{border-color:var(--border-dark);background:var(--primary-bg);color:var(--text2)}

/* 구분 (회사 / 망 ..) 별 줄 + 타일 */
.hj{display:flex;flex-direction:column;gap:8px;margin-bottom:20px}
.hj-row{display:grid;grid-template-columns:160px 1fr;gap:8px}
.hj-title{display:flex;flex-direction:column;justify-content:center;gap:2px;padding:10px 14px;border-radius:var(--radius-s);
 border:1px solid var(--ok-line);background:var(--surface);color:var(--text);box-shadow:var(--shadow)}
.hj-title:hover{text-decoration:none;border-color:var(--primary)}
.hj-title .hj-top{display:flex;align-items:center;justify-content:space-between;gap:6px;font-weight:700}
.hj-title .ic{color:var(--ok)}
.hj-title small{font-size:12px;color:var(--muted)}
.hj-row.bad .hj-title{border-color:var(--bad);background:var(--bad);color:#fff}
.hj-row.bad .hj-title small{color:rgba(255,255,255,.85)}
.count{min-width:26px;padding:0 8px;border-radius:999px;background:#fff;color:#dc2626;font-size:13px;text-align:center}
.hj-left{display:flex;flex-direction:column;gap:4px;min-width:0}
.hj-left .hj-title{flex:1}
.hj-left{position:relative}
/* 구분 이름에 마우스 = 최근 24 시간 그래프 (webtime.go dashPop). 이름 칸 오른쪽에 붙여 띄움 (사이 틈 없음 = 그래프로 옮겨가도 :hover 유지) */
.hj-pop{display:none;position:absolute;left:100%;top:0;z-index:20;width:min(360px,calc(100vw - 260px));padding-left:6px}
.hj-left:hover .hj-pop{display:block}
.hj-pop>.card{margin:0;box-shadow:0 8px 24px rgba(15,23,42,.18)}
/* 작은 그래프 (대시보드 마우스 그래프 .hj-pop, 국제 화면 위 그래프 둘 .tl-pair) */
.hj-pop .tl-plot,.tl-pair .tl-plot{height:65px}
.hj-pop .card-h,.tl-pair .card-h{padding:6px 10px;font-size:13px}.hj-pop .tl-legend,.tl-pair .tl-legend{display:none}
.hj-pop .tl-chart,.tl-pair .tl-chart{grid-template-columns:28px 1fr;gap:4px;padding:6px 10px 0}.hj-pop .tl-chart.ax,.tl-pair .tl-chart.ax{padding:0 10px 6px}
.hj-pop .tl-axis span:nth-child(even),.tl-pair .tl-axis span:nth-child(even){display:none}
.tl-pair{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px}.tl-pair>.card{margin:0}
/* 발생 추이 (webtime.go) */
.k1{--c:var(--s1)}.k2{--c:var(--s2)}.k3{--c:var(--s3)}.k4{--c:var(--s4)}.k5{--c:var(--s5)}.k6{--c:var(--s6)}.k7{--c:var(--s7)}.k8{--c:var(--s8)}
.tl-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px;color:var(--text2)}
.tl-head .pager{margin-left:auto}
.tl-legend{display:flex;flex-wrap:wrap;gap:4px 16px;padding:10px 14px 8px;font-size:13px}
.tl-legend a{display:inline-flex;align-items:center;gap:6px;color:var(--text)}
.tl-legend i{width:14px;height:3px;border-radius:2px;background:var(--c)}
.tl-legend small{color:var(--muted)}
.tl-chart{display:grid;grid-template-columns:44px 1fr;gap:6px;padding:0 14px}
.tl-chart.ax{padding-bottom:12px}
.tl-y{position:relative;font-size:11px;color:var(--muted);text-align:right}
.tl-y span{position:absolute;right:0;transform:translateY(50%);font-variant-numeric:tabular-nums}
.tl-plot{position:relative;height:180px;cursor:crosshair}
.tl-lines{display:block;width:100%;height:100%}
.tl-grid{stroke:var(--border);stroke-width:1;vector-effect:non-scaling-stroke}
.tl-line{fill:none;stroke:var(--c);stroke-width:2;stroke-linejoin:round;vector-effect:non-scaling-stroke}
.tl-on{stroke:var(--primary);stroke-width:1.5;stroke-dasharray:3 3;vector-effect:non-scaling-stroke}
.tl-guide{position:absolute;top:0;bottom:0;width:1px;background:var(--muted);pointer-events:none}
.tl-tip{position:absolute;top:4px;z-index:2;padding:6px 9px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);box-shadow:var(--shadow);
 font-size:12px;white-space:nowrap;pointer-events:none}
.tl-tip b{display:block;margin-bottom:2px}
.tl-tip div{display:flex;align-items:center;gap:6px}.tl-tip i{width:10px;height:3px;border-radius:2px;background:var(--c)}
.tl-tip span{margin-left:auto;padding-left:12px;font-variant-numeric:tabular-nums;font-weight:600}
.tl-axis{position:relative;height:16px;font-size:11px;color:var(--muted)}
.tl-axis span{position:absolute;transform:translateX(-50%);white-space:nowrap}
.tl-axis span:first-child{transform:none}.tl-axis span:last-child{transform:translateX(-100%)}
.hj-none{display:flex;align-items:center;padding:10px 14px;border-radius:var(--radius-s);border:1px dashed var(--border-dark);color:var(--muted);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:6px}
.tile{position:relative;display:flex;flex-direction:column;gap:1px;min-width:0;padding:8px 10px 9px 14px;overflow:hidden;
 border-radius:var(--radius-s);border:1px solid var(--bad-line);background:var(--bad-bg);color:var(--text);box-shadow:var(--shadow);line-height:1.35}
.tile::before{content:"";position:absolute;inset:0 auto 0 0;width:4px;background:var(--bad)}
.tile.mid{border-color:var(--warn-line);background:var(--warn-bg)}.tile.mid::before{background:var(--warn)}
.tile:hover{border-color:var(--primary);text-decoration:none}
.t-pfx{font:700 17px/1.25 var(--mono);color:var(--bad-text);letter-spacing:-.02em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tile.mid .t-pfx{color:var(--warn-text)}
.t-top{display:flex;align-items:baseline;justify-content:space-between;gap:6px;min-width:0}
.t-n{flex:none;padding:0 7px;border-radius:999px;background:var(--bad);color:#fff;font-size:12px;font-weight:700}.tile.mid .t-n{background:var(--warn)}
.t-pfx small{font-size:13px;font-weight:600;color:var(--muted);margin-left:1px}
.t-as{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:13px}
.t-sub{font-size:12px;color:var(--text2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tile.more{justify-content:center;align-items:center;background:var(--surface);border-color:var(--border);color:var(--primary);font-weight:600}
.tile.more::before{display:none}

/* 카드 / 표 */
.card{margin-bottom:16px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden}
.card-h{display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:13px 18px;border-bottom:1px solid var(--border);font-size:15px;font-weight:600}
.card-h .ic{color:var(--primary)}
.card.bad .card-h .ic{color:var(--bad)}
.card-h small{font-size:13px;font-weight:400;color:var(--muted)}
.card-h .pager{margin-left:auto}
.card-f{display:flex;justify-content:flex-end;padding:10px 18px;border-top:1px solid var(--border)}
.card-b{padding:16px 18px}
.pill{padding:1px 9px;border-radius:999px;background:var(--surface-alt);border:1px solid var(--border);font-size:12px;font-weight:600;color:var(--text2)}
.tw{overflow-x:auto}
.dt{width:100%;border-collapse:collapse}
.dt th,.dt td{padding:8px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;white-space:nowrap}
.dt th{position:sticky;top:0;background:var(--surface-alt);color:var(--text2);font-size:12.5px;font-weight:600}
.dt tbody tr:hover{background:var(--hover)}
.dt tbody tr:last-child td{border-bottom:0}
.dt td.n{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:var(--mono);font-size:12.5px}
.b{font-weight:700}
.path{max-width:320px;overflow:hidden;text-overflow:ellipsis}
.tm{font-size:12.5px;color:var(--text2);font-variant-numeric:tabular-nums}
.why{min-width:120px;white-space:normal!important}
.why details summary{cursor:pointer;color:var(--primary);font-size:12.5px}
.why details div{margin-top:4px;font-size:12px;color:var(--text2);white-space:normal;max-width:520px}
.badge{display:inline-block;min-width:38px;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:700;text-align:center;
 background:var(--surface-alt);color:var(--text2);border:1px solid var(--border)}
.badge.high{background:var(--bad);border-color:var(--bad);color:#fff}
.badge.mid{background:var(--warn-bg);border-color:var(--warn);color:var(--warn-text)}
.embed-w{height:var(--h,180px);overflow:hidden} /* 보이는 높이 (embed.<키>.height). 위 --cut px (embed.<키>.cut) 는 잘라 숨김 */
.embed{display:block;width:100%;height:calc(var(--h,180px) + var(--cut,0px));margin-top:calc(-1 * var(--cut,0px));border:0}
/* 바깥 화면 카드 닫기 / 열기 (12-01 사용자) : .shut = 닫힘 (제목 줄만, iframe 은 주소를 빼서 읽기 멈춤) */
.embed-b{display:flex;gap:6px;margin-left:auto}.embed-c .e-o,.embed-c.shut .e-x{display:none}.embed-c.shut .e-o{display:inline}
.embed-c.shut .embed-w{display:none}.embed-c.shut .card-h{border-bottom:0}
.empty{display:flex;align-items:center;gap:8px;padding:22px 18px;color:var(--muted)}
.empty .ic{color:var(--ok)}
.pager{display:flex;align-items:center;gap:6px}
.btn{display:inline-flex;align-items:center;gap:4px;height:30px;padding:0 11px;border-radius:var(--radius-s);border:1px solid var(--border-dark);
 background:var(--surface);color:var(--text);font-size:13px;font-weight:500}
.btn:hover{border-color:var(--primary);color:var(--primary);text-decoration:none}
.btn.off{opacity:.45;pointer-events:none}
.pg{min-width:64px;text-align:center;font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}
.pgin{width:64px;height:26px;padding:0 4px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:inherit;text-align:center}
.tabs{display:inline-flex;gap:2px;margin-bottom:14px;padding:3px;border-radius:10px;background:var(--surface);border:1px solid var(--border)}
.tabs a{display:inline-flex;align-items:center;gap:6px;padding:6px 14px;border-radius:7px;color:var(--text2);font-weight:600;font-size:13px}
.tabs a:hover{background:var(--hover);text-decoration:none}
.tabs a.on{background:var(--primary);color:#fff}
.tabs+.tabs{margin-left:8px}
.tabs .tab-gap{width:0;margin:6px 2px;border-left:1px solid var(--border-dark)} /* 이력 화면 : 국내 구분과 국제 사이 세로 선 (빈 공간 없이) */
.tabs a.on .pill{background:rgba(255,255,255,.2);border-color:transparent;color:#fff}

/* 시스템 상태 */
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;padding:16px 18px}
.stat{position:relative;display:flex;flex-direction:column;gap:1px;padding:10px 12px 11px 15px;border-radius:var(--radius-s);border:1px solid var(--border);background:var(--surface-alt);overflow:hidden}
.stat::before{content:"";position:absolute;inset:0 auto 0 0;width:4px;background:var(--border-dark)}
.stat.ok::before{background:var(--ok)}.stat.bad::before{background:var(--bad)}.stat.warn::before{background:var(--warn)}
.s-name{font-size:12.5px;font-weight:600;color:var(--text2)}
.s-val{font-size:20px;font-weight:800;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.stat.bad .s-val{color:var(--bad)}
.s-val small{margin-left:3px;font-size:12.5px;font-weight:600;color:var(--muted)}
.s-sub{font-size:12px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.foot{font-size:12.5px;color:var(--muted)}

/* 조회 */
.form{display:flex;flex-wrap:wrap;align-items:flex-end;gap:10px}
.form label{display:flex;flex-direction:column;gap:4px;font-size:12.5px;font-weight:600;color:var(--text2)}
.form input{height:36px;padding:0 11px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:14px var(--mono)}
.form select{height:36px;padding:0 8px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:14px var(--font)}
.form input:focus{outline:2px solid var(--primary);outline-offset:-1px}
.form button{height:36px;padding:0 18px;border:0;border-radius:var(--radius-s);background:var(--primary);color:#fff;font:600 14px var(--font);cursor:pointer}
.verdict{display:flex;align-items:center;gap:14px;padding:16px 18px;border-bottom:1px solid var(--border)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:8px 20px;padding:16px 18px;margin:0}
.kv dt{color:var(--muted);font-size:13px}.kv dd{margin:0}
.reason{display:flex;gap:10px;padding:3px 0}.reason .badge{min-width:46px}
/* 근거 짧은 표시 (누르면 다음 줄에 근거 글) */
.tag{display:inline-block;padding:0 7px;margin:1px 4px 1px 0;border-radius:4px;font-size:11.5px;font-weight:600;line-height:18px;
 background:var(--surface-alt);color:var(--text2);border:1px solid var(--border)}
.tag.bad{background:var(--bad-bg);border-color:var(--bad-line);color:var(--bad-text)}
.tag.warn{background:var(--warn-bg);border-color:var(--warn-line);color:var(--warn-text)}
.tag.ok{background:var(--ok-bg);border-color:var(--ok-line);color:var(--ok-text)}
.tagbtn{all:unset;cursor:pointer;white-space:nowrap}.tagbtn::after{content:"▾";margin-left:2px;color:var(--muted);font-size:11px}
.tagbtn[aria-expanded=true]::after{content:"▴"}.tagbtn:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.dt tr:has(+ tr.rx){cursor:pointer} /* 아무 데나 눌러 근거 펼침 */
.dt tr.rx td{white-space:normal;background:var(--surface-alt);font-size:12.5px;color:var(--text2);padding:6px 12px 8px}
.rx .rl{display:flex;gap:8px;align-items:baseline;padding:2px 0}.rx .rl .tag{flex:none;min-width:96px;text-align:center}


/* 표 헤더 정렬 / 이름 칸 */
.dt th a{color:inherit}.dt th.sorted a{color:var(--primary)}
.nm{font-size:12.5px;color:var(--text2);max-width:210px;overflow:hidden;text-overflow:ellipsis}
.st-open{color:var(--bad);font-weight:700}.st-white{color:var(--text2)}.st-end{color:var(--muted)}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}

/* AS Path 그래프 */
.gw{padding:12px 6px}
.graph{display:block;font-family:var(--font)}
.g-axis{stroke:var(--border-dark);stroke-dasharray:4 4}
.g-colh{fill:var(--muted);font-size:13px;font-weight:700}
.g-edge{fill:none;stroke:#b8c8e6;stroke-linecap:round}.g-edge.max{stroke:#3a62ad}
.g-elabel{fill:#3a62ad;font-size:12px;font-weight:700;stroke:var(--surface);stroke-width:4px;paint-order:stroke}
.g-node rect{fill:var(--surface);stroke:#c5d3ea;stroke-width:2}
.g-node.origin rect{fill:#fdecec;stroke:#d77}
.g-node.last rect{stroke:#2e8b57}
.g-node:hover rect{stroke:var(--primary)}
.g-as{fill:#1f3a68;font-size:14px;font-weight:700}.g-sub{fill:#5a6780;font-size:12px}
/* 수신 N건 알약 : .g-node rect (흰 바탕) 보다 강하게 (11-25 : Day 에서 흰 글자 + 흰 바탕이라 안 보였음) */
.g-node rect.g-last{fill:#1f7a4a;stroke:var(--surface);stroke-width:2}.g-lastt{fill:#fff;font-size:11px;font-weight:700}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .g-node rect.g-last{fill:#2f9e5f;stroke:var(--surface)}}
:root[data-theme=dark] .g-node rect.g-last{fill:#2f9e5f;stroke:var(--surface)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .g-edge{stroke:#3a4a6e}:root:not([data-theme=light]) .g-edge.max{stroke:#7aa2ff}:root:not([data-theme=light]) .g-elabel{fill:#9dbbff}:root:not([data-theme=light]) .g-node rect{stroke:#3a4a6e}:root:not([data-theme=light]) .g-node.origin rect{fill:#3a1518;stroke:#c55}:root:not([data-theme=light]) .g-as{fill:#cfe0ff}:root:not([data-theme=light]) .g-sub{fill:#9aa8c2}}
:root[data-theme=dark] .g-edge{stroke:#3a4a6e}:root[data-theme=dark] .g-edge.max{stroke:#7aa2ff}:root[data-theme=dark] .g-elabel{fill:#9dbbff}:root[data-theme=dark] .g-node rect{stroke:#3a4a6e}:root[data-theme=dark] .g-node.origin rect{fill:#3a1518;stroke:#c55}:root[data-theme=dark] .g-as{fill:#cfe0ff}:root[data-theme=dark] .g-sub{fill:#9aa8c2}

/* 응급 조치 / 메일 / 예외 양식 */
.mitig p{margin:0 0 6px}
.cfgw{position:relative}
.cfgw .copy{position:absolute;top:6px;right:6px;height:28px;padding:0 10px;font-size:12.5px}
.cfgw .copy.done{border-color:var(--ok);color:var(--ok)}
pre.cfg{padding-right:84px!important;margin:6px 0 14px;padding:12px 14px;border-radius:var(--radius-s);border:1px solid var(--border);background:var(--surface-alt);
 font:12.5px/1.5 var(--mono);white-space:pre;overflow-x:auto;user-select:all;cursor:copy}
fieldset{margin:0;padding:0;border:0;min-width:0}
.mailt input.mto{width:100%;min-width:260px}
.mailt input[type=checkbox]{width:16px;min-width:0;margin:0}
.mailt th,.mailt td{width:1%}.mailt th:last-child,.mailt td:last-child{width:auto}
.mailt th:first-child,.mailt td:first-child{padding-left:14px;padding-right:6px;text-align:center}
.dt td input[type=checkbox]{width:16px;height:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:10px}
.form textarea,.grid2 textarea{width:100%;padding:8px 10px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:12.5px/1.5 var(--mono)}
.field{display:flex;flex-direction:column;gap:4px;margin-top:10px;font-size:12.5px;font-weight:600;color:var(--text2)}
.field input{height:36px;padding:0 11px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:14px var(--mono)}
.badge.origin{background:var(--bad);border-color:var(--bad);color:#fff}.badge.transit{background:var(--warn-bg);border-color:var(--warn);color:var(--warn-text)}
details>summary.btn{list-style:none;margin-bottom:6px;cursor:pointer}
details[open]>summary .if-closed,details:not([open])>summary .if-open{display:none}details>summary.btn::-webkit-details-marker{display:none}
.btn.danger,.form button.danger{background:var(--bad);border-color:var(--bad);color:#fff}
.btn.primary{background:var(--primary);border-color:var(--primary);color:#fff}
.form-actions{display:flex;gap:8px;margin-top:12px}
.who{display:inline-flex;align-items:center;gap:6px;margin-left:6px;font-size:13px;font-weight:600;color:var(--text2)}
.who small{font-weight:500;color:var(--muted)}
form.inl{display:inline;margin:0}
.login{max-width:440px;margin:32px auto}
.login .form{flex-direction:column;align-items:stretch}
.qr{width:200px;height:200px;display:block;margin:10px 0;border:1px solid var(--border)}
.secret{font:600 15px var(--mono);letter-spacing:.04em;user-select:all;word-break:break-all}
/* 로그인 / OTP 화면 = 메뉴 / 머리 없이 가운데 상자 + 아래 경고 문구 (12-02, nms 로그인 화면 모양) */
body.auth{min-height:100vh;display:flex;flex-direction:column;margin:0}
.auth-main{flex:1;display:flex;align-items:center;justify-content:center;padding:32px 16px}
.auth-box{width:100%;max-width:400px;padding:36px 32px 28px;border-radius:var(--radius);border:1px solid var(--border);background:var(--surface);box-shadow:0 10px 30px rgba(15,23,42,.08);text-align:center}
.auth-mark{display:inline-flex;align-items:center;justify-content:center;width:56px;height:56px;margin-bottom:14px;border-radius:14px;background:var(--primary-bg);color:var(--primary)}
.auth-mark img{width:34px;height:34px}
.auth-mark svg{width:28px;height:28px}
.auth-box h1{margin:0 0 6px;font-size:22px;font-weight:700}
.auth-sub{margin:0 0 22px;color:var(--muted);font-size:14px}
.auth-box .note{text-align:left}
.auth-box form{display:flex;flex-direction:column;gap:12px;margin:0}
.auth-in{position:relative}
.auth-in input{width:100%;box-sizing:border-box;height:46px;padding:0 14px 0 42px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text);font:15px var(--font)}
.auth-in input:focus,.otp-cells input:focus{outline:none;border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-bg)}
.auth-in svg{position:absolute;left:14px;top:50%;width:18px;height:18px;transform:translateY(-50%);color:var(--muted)}
.auth-in:focus-within svg{color:var(--primary)}
.auth-opt{display:flex;align-items:center;gap:8px;font-size:14px;color:var(--text2);cursor:pointer;user-select:none}
.auth-opt input{width:16px;height:16px;margin:0;accent-color:var(--primary)}
.auth-btn{height:46px;border:0;border-radius:var(--radius-s);background:var(--primary);color:#fff;font:600 15px var(--font);cursor:pointer}
.auth-btn:hover{filter:brightness(1.08)}
.auth-btn:disabled{opacity:.6;cursor:default}
.auth-link{margin-top:18px;font-size:13.5px}
.auth-link button{border:0;background:none;color:var(--muted);font:inherit;cursor:pointer;text-decoration:underline}
.auth-link button:hover{color:var(--primary)}
.otp-cells{display:flex;justify-content:center;gap:8px}
.otp-cells input{width:46px;height:56px;padding:0;box-sizing:border-box;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface-alt);color:var(--text);font:600 26px var(--mono);text-align:center;caret-color:var(--primary)}
.otp-cells input:nth-child(3){margin-right:10px}
.auth-box .qr{margin:4px auto 10px}
.auth-help{margin:0 0 10px;font-size:13.5px;color:var(--text2);text-align:left}
.auth-warn{padding:16px;color:var(--muted);font-size:12px;line-height:1.5;text-align:center}
.auth-warn p{margin:2px 0}
@media (max-width:480px){.auth-box{padding:28px 20px 22px}.otp-cells{gap:6px}.otp-cells input{width:40px;height:50px;font-size:22px}.otp-cells input:nth-child(3){margin-right:6px}}
.acct td form{display:inline-flex;gap:4px;margin:0}
.acct select{height:30px;padding:0 6px;border-radius:var(--radius-s);border:1px solid var(--border-dark);background:var(--surface);color:var(--text)}
.ro{opacity:.75}
@media (max-width:900px){.grid2{grid-template-columns:1fr}}

/* 좁은 화면 : 메뉴는 숨겨 두고 ☰ 로 왼쪽에서 밀려 나옴 (바깥 / × 를 누르면 닫힘) */
@media (max-width:900px){
 .app{display:block}
 .side{position:fixed;top:0;left:0;bottom:0;z-index:60;width:260px;max-width:85vw;height:auto;transform:translateX(-100%);visibility:hidden;transition:transform .25s ease,visibility 0s .25s}
 html.side-open .side{transform:none;visibility:visible;transition:transform .25s ease,visibility 0s;box-shadow:4px 0 24px rgba(0,0,0,.35)}
 html.side-open .side-back{display:block;position:fixed;inset:0;z-index:55;background:rgba(15,23,42,.45)}
 .menu-btn{display:flex}.menu-btn .i-unfold,.fold .i-fold{display:none}.fold .i-x{display:inline}
 .top,.content{padding-left:16px;padding-right:16px}
 /* 끔 / 켬, Day / Night, 화면, 언어 단추 = 제목 아래 한 줄, 넘치면 좌우 스크롤 (11-26 사용자) */
 .top{flex-wrap:wrap;row-gap:8px}
 .tools{flex:1 0 100%;margin-left:0;flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;padding-bottom:2px}
 .hj-row{grid-template-columns:1fr}
 .hj-pop{display:none!important}
 .tl-pair{grid-template-columns:1fr}
 .tl-plot{height:140px}
}
{{end}}`

const webHTML = `
{{define "head"}}<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{{with .Refresh}}<noscript><meta http-equiv="refresh" content="{{.}}"></noscript>{{end}}
<script>try{var t=localStorage.getItem("hw-theme");if(t)document.documentElement.dataset.theme=t;if(localStorage.getItem("hw-side")==="1")document.documentElement.classList.add("side-hidden")}catch(e){}</script>
<title>{{.Title}} · hijackwatch</title>
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<style>{{template "css"}}</style></head><body data-refresh="{{.Refresh}}"><div class="app">
<nav class="side" onmouseenter="hwPeekKeep()" onmouseleave="hwPeekLater(false)">
 <div class="side-head"><a class="brand" href="/"><img class="logo" src="logo.svg" alt=""><span><b>hijackwatch</b><small>{{T "brand_sub"}}</small></span></a>
 <button type="button" class="fold" onclick="hwSide()" title="{{T "menu_fold"}}" aria-label="{{T "menu_fold"}}">{{icon "fold"}}{{icon "pin"}}{{icon "x"}}</button></div>
 <a class="nav-item{{if eq .Active "dash"}} on{{end}}" href="/">{{icon "grid"}}{{T "nav_dash"}}</a>
 <a class="nav-item{{if eq .Active "tl"}} on{{end}}" href="/timeline">{{icon "chart"}}{{T "nav_timeline"}}</a>
 <div class="nav-h">{{T "nav_cats"}}</div>
 {{range .Nav}}<div class="nav-lv"><a class="nm{{if eq $.Active (printf "w%d-all" .Category)}} on{{end}}" href="/watch?cat={{.Category}}&v=all" title="IPv4 + IPv6">{{.Name}}</a><a{{if eq $.Active (printf "w%d-4" .Category)}} class="on"{{end}} href="/watch?cat={{.Category}}&v=4">IPv4</a><a{{if eq $.Active (printf "w%d-6" .Category)}} class="on"{{end}} href="/watch?cat={{.Category}}&v=6">IPv6</a></div>
 {{end}}{{if .NavWorld}}<div class="nav-lv"><a class="nm{{if eq .Active "sus-all"}} on{{end}}" href="/suspects?v=all" title="IPv4 + IPv6">{{T "nav_world"}}</a><a{{if eq .Active "sus-4"}} class="on"{{end}} href="/suspects?v=4">IPv4</a><a{{if eq .Active "sus-6"}} class="on"{{end}} href="/suspects?v=6">IPv6</a></div>{{end}}
 {{if not .Guest}}<div class="nav-h">{{T "nav_analysis"}}</div>
 {{if .ScopeWorld}}<div class="nav-lv"><a class="nm{{if eq .Active "inv-all"}} on{{end}}" href="/invalid?v=all" title="IPv4 + IPv6">ROV Invalid</a><a{{if eq .Active "inv-4"}} class="on"{{end}} href="/invalid?v=4">IPv4</a><a{{if eq .Active "inv-6"}} class="on"{{end}} href="/invalid?v=6">IPv6</a></div>
 <div class="nav-lv"><a class="nm{{if eq .Active "aspa-all"}} on{{end}}" href="/aspa?v=all" title="IPv4 + IPv6">ASPA Invalid</a><a{{if eq .Active "aspa-4"}} class="on"{{end}} href="/aspa?v=4">IPv4</a><a{{if eq .Active "aspa-6"}} class="on"{{end}} href="/aspa?v=6">IPv6</a></div>
 <a class="nav-item{{if eq .Active "chk"}} on{{end}}" href="/check">{{icon "search"}}{{T "nav_check"}}</a>{{end}}
 {{if not .Viewer}}<a class="nav-item{{if eq .Active "hist"}} on{{end}}" href="/history{{with .HistCat}}?cat={{.}}{{end}}">{{icon "clock"}}{{T "nav_history"}}</a>{{end}}
 {{if .Admin}}<a class="nav-item{{if eq .Active "set"}} on{{end}}" href="/settings">{{icon "gear"}}{{T "nav_settings"}}</a>
 {{if .AuthOn}}<a class="nav-item{{if eq .Active "users"}} on{{end}}" href="/users">{{icon "user"}}{{T "nav_users"}}</a>{{end}}{{end}}{{end}}
 <div class="nav-foot">{{.Now}}</div>
</nav>
<div class="side-back" onclick="hwSide()"></div><div class="side-edge" onmouseenter="hwPeekLater(true)" onmouseleave="hwPeekLater(false)"></div>
<div class="main"><header class="top"><button type="button" class="menu-btn" onclick="hwSide()" onmouseenter="hwPeekLater(true)" onmouseleave="hwPeekLater(false)" title="{{T "menu"}}" aria-label="{{T "menu"}}">{{icon "unfold"}}{{icon "menu"}}</button><div><h1>{{.Title}}</h1></div>
<div class="tools">
{{if .Refresh}}<div class="seg snd" id="seg-sound" role="group" aria-label="{{T "sound"}}"><button type="button" data-v="off" onclick="hwSound(false)">{{icon "spkoff"}}<span>{{T "off"}}</span></button><button type="button" data-v="on" onclick="hwSound(true)">{{icon "spk"}}<span>{{T "on"}}</span></button></div>{{end}}
{{if .Auto}}<div class="seg" id="seg-auto" role="group" aria-label="{{T "auto_refresh"}}" data-sec="{{.Auto}}" title="{{T "auto_every"}}"><button type="button" data-v="off" onclick="hwAuto(false)"><span>{{T "auto_off"}}</span></button><button type="button" data-v="on" onclick="hwAuto(true)">⟳ <span>{{T "auto_on"}}</span></button></div>{{end}}
<div class="seg" id="seg-theme" role="group" aria-label="{{T "theme"}}"><button type="button" data-v="light" onclick="hwTheme('light')">☀ Day</button><button type="button" data-v="dark" onclick="hwTheme('dark')">☾ Night</button></div>
<div class="seg" id="seg-lang" role="group" aria-label="{{T "lang"}}"><a class="sw{{if eq .Lang "ko"}} on{{end}}" href="{{.LangHref.ko}}" lang="ko">한국어</a><a class="sw{{if eq .Lang "en"}} on{{end}}" href="{{.LangHref.en}}" lang="en">English</a></div>
{{if .AuthOn}}{{with .Me}}{{if .ID}}<span class="who">{{icon "user"}}<span>{{.Name}}</span><small>{{.Role.Label}}{{with .Group}} {{.}}{{end}}</small></span>{{if not .Token}}<a class="btn" href="/password">{{T "password"}}</a><form method="post" action="/logout" class="inl"><button type="submit" class="btn">{{T "logout"}}</button></form>{{else if ne $.Active "login"}}<a class="btn primary" href="/login" title="{{T "login_other"}}">{{T "login"}}</a>{{end}}{{else if ne $.Active "login"}}<a class="btn primary" href="/login">{{T "login"}}</a>{{end}}{{end}}{{end}}
</div></header>
<main class="content">{{end}}

{{define "foot"}}</main></div></div>
<script>
var HWT={spk_on:{{T "spk_on"}},spk_off:{{T "spk_off"}},snd_wait:{{T "snd_wait"}},snd_noalarm:{{T "snd_noalarm"}},snd_alarm:{{T "snd_alarm"}},snd_on:{{T "snd_on"}},snd_on_none:{{T "snd_on_none"}},snd_spoke:{{T "snd_spoke"}},snd_novoice:{{T "snd_novoice"}},snd_mp3:{{T "snd_mp3"}},snd_nowa:{{T "snd_nowa"}},snd_beep:{{T "snd_beep"}},snd_fail:{{T "snd_fail"}},snd_refresh_fail:{{T "snd_refresh_fail"}},snd_click:{{T "snd_click"}},snd_press:{{T "snd_press"}}}; /* 소리 / 단추 글 (i18n.go, 서버가 이 화면 언어로) */
function hwMore(b){var r=b.closest("tr").nextElementSibling;r.hidden=!r.hidden;b.setAttribute("aria-expanded",!r.hidden)}
/* 근거가 있는 줄은 아무 데나 눌러도 펼침 (11-26 사용자). 링크 / 단추 / 입력 칸을 누른 것과 글자를 끌어 고른 것은 빼고, 근거 단추를 대신 누름 */
document.addEventListener("click",function(ev){var t=ev.target;if(!t.closest)return;
 if(t.closest("a,button,input,select,textarea,label,summary"))return;
 var tr=t.closest("tr");if(!tr||tr.classList.contains("rx"))return;
 var b=tr.querySelector(".tagbtn"),nx=tr.nextElementSibling;if(!b||!nx||!nx.classList.contains("rx"))return;
 var sel=window.getSelection&&getSelection();if(sel&&!sel.isCollapsed&&tr.contains(sel.anchorNode))return;
 hwMore(b)});
function hwCopy(b){
 var p=b.parentNode.querySelector("pre"), t=p.textContent, l=b.querySelector("span");
 function ok(){var o=l.dataset.ko||l.textContent;l.dataset.ko=o;l.textContent=l.dataset.ok;b.classList.add("done");setTimeout(function(){l.textContent=o;b.classList.remove("done")},1500)}
 function fb(){var r=document.createRange();r.selectNodeContents(p);var s=getSelection();s.removeAllRanges();s.addRange(r);
  try{if(document.execCommand("copy")){ok()}}catch(e){}}
 if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(ok,fb)}else{fb()}
}
/* ---- 한국어 / English : 언어는 서버가 정해 그 언어로 그림 (i18n.go pickLang = ?lang > 쿠키 lang > 설정 > 브라우저 언어, <html lang>).
   이 JS 의 글은 위 HWT (서버가 넣음). hwLang = 경보 목소리 언어 ---- */
function hwGet(k,d){try{return localStorage.getItem(k)||d}catch(e){return d}}
function hwSet(k,v){try{localStorage.setItem(k,v)}catch(e){}}
function hwLang(){return document.documentElement.lang==="en"?"en":"ko"}
/* 바깥 화면 카드 닫기 / 열기 : 브라우저에 남음 (localStorage hw-embed-<키> = shut). 닫으면 iframe src 를 빼 두어 바깥 화면이 돌지 않음 */
function hwEmbed(c){var f=c.querySelector("iframe.embed"),shut=!c.classList.contains("shut");c.classList.toggle("shut",shut);
 if(shut){f.dataset.src=f.getAttribute("src");f.removeAttribute("src")}else if(f.dataset.src)f.setAttribute("src",f.dataset.src);
 hwSet("hw-embed-"+c.dataset.k,shut?"shut":"open")}

/* ---- 왼쪽 메뉴 접기 / 펴기 (css 의 side-hidden / side-peek / side-open 주석) ----
   hwSide : 넓은 화면 = 접기 <-> 펴기 (hw-side 에 기억, 잠깐 보기 중이면 그대로 고정), 좁은 화면 = 열기 <-> 닫기 */
function hwNarrow(){return matchMedia("(max-width:900px)").matches}
function hwSide(){var c=document.documentElement.classList;
 if(hwNarrow()){c.toggle("side-open");return}
 clearTimeout(hwPeekT);c.remove("side-peek");hwSet("hw-side",c.toggle("side-hidden")?"1":"")}
/* 잠깐 보기 : » 나 왼쪽 끝 띠에 마우스를 올리면 200ms 뒤 덮어서 열고, 메뉴 밖으로 나가면 300ms 뒤 닫음 (기억 안 함) */
var hwPeekT=null;
function hwPeekLater(open){var c=document.documentElement.classList;clearTimeout(hwPeekT);
 if(open&&(c.contains("side-peek")||!c.contains("side-hidden")||hwNarrow()||!matchMedia("(hover:hover)").matches))return;
 hwPeekT=setTimeout(function(){c.toggle("side-peek",open)},open?200:300)}
function hwPeekKeep(){if(document.documentElement.classList.contains("side-peek"))clearTimeout(hwPeekT)}
/* 뒤로 가기로 돌아온 페이지 (bfcache) 는 좁은 화면 메뉴를 닫아 둠 */
window.addEventListener("pageshow",function(){document.documentElement.classList.remove("side-open","side-peek")});

/* ---- Day / Night (localStorage hw-theme, 없으면 OS 설정) ---- */
function hwThemeNow(){var t=document.documentElement.dataset.theme;if(t)return t;return matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light"}
function hwTheme(t){if(hwThemeNow()===t)return;document.documentElement.dataset.theme=t;hwSet("hw-theme",t);hwTools();
 /* 바깥 화면 카드 iframe 은 읽을 때의 color-scheme (이 페이지에서 물려받음) 만 보고 스스로 새로 고칠 때는 안 바꿈 -> 새 iframe 으로 바꿈
    (같은 src 를 다시 넣으면 주소가 # 로 끝나 Chrome 이 다시 읽지 않음) */
 document.querySelectorAll("iframe.embed").forEach(function(f){f.replaceWith(f.cloneNode())})}

/* ---- 소리 : 한 번 눌러 켜면 (브라우저가 소리를 허락) 이 페이지는 새로 읽지 않고 내용만 고치며 경보마다 말함 ---- */
var hwSoundOn=false,hwAC=null,hwSndWait=false;
function hwSound(on){if(on===hwSoundOn)return;hwSoundOn=on;hwSet("hw-snd",on?"on":"off");hwSndWait=false;
 if(hwSoundOn){hwSndMsg="";try{hwAC=hwAC||new (window.AudioContext||window.webkitAudioContext)();hwAC.resume()}catch(e){}hwAlarm(true)} /* 누른 때 열어야 나중에도 소리가 남 */
 else{try{speechSynthesis.cancel()}catch(e){}var a=document.getElementById("hw-mp3");if(a)a.pause();if(hwAC)hwAC.suspend()}
 hwTools()}
/* hwSoundInit : 켬 을 기억 (localStorage hw-snd, 11-26 사용자 : 다른 페이지에 갔다 오면 끔). 새로 읽은 페이지는 누른 동작이 없어
   브라우저가 소리를 막을 수 있음 -> AudioContext 가 running 이면 허락된 것 (같은 사이트에서 누른 적이 있거나 사이트 설정 허용),
   아니면 켬 단추를 깜빡이며 (hwSndWait) 이 페이지 아무 곳이나 처음 누를 때 (pointerdown / keydown) 소리를 엶 */
function hwSoundInit(){if(!document.getElementById("seg-sound")||hwGet("hw-snd","off")!=="on")return;
 hwSoundOn=true;try{hwAC=new (window.AudioContext||window.webkitAudioContext)()}catch(e){}
 if(hwAC&&hwAC.state==="running"){hwAlarm();return}
 hwSndWait=true;
 function go(){document.removeEventListener("pointerdown",go,true);document.removeEventListener("keydown",go,true);if(!hwSndWait)return;hwSndWait=false;
  try{hwAC&&hwAC.resume()}catch(e){}
  var a=document.getElementById("hw-mp3");if(a)hwMp3Unlock(a);
  try{var u=new SpeechSynthesisUtterance(" ");u.volume=0;speechSynthesis.speak(u)}catch(e){} /* 누른 동작 안에서 한 번 = 뒤의 음성 허락 */
  setTimeout(function(){hwTools();hwAlarm()},300)} /* 끔 을 누른 것이면 그것이 먼저 */
 document.addEventListener("pointerdown",go,true);document.addEventListener("keydown",go,true)}
/* 구분별 스피커 (localStorage hw-spk = 켠 구분 열쇠 "1,4,world", "-" = 모두 끔, 없으면 설정 alarm_categories) */
function hwSpkKey(){var m=document.getElementById("hw-alarm");return (m&&m.dataset.spkKey)||"hw-spk"} /* 화면마다 따로 (view.go spkKey) */
function hwSpkSel(){var v=hwGet(hwSpkKey(),"");if(v==="-")return [];if(v)return v.split(",");var m=document.getElementById("hw-alarm");return (m&&m.dataset.def||"").split(",").filter(Boolean)}
function hwSpk(e,el){e.preventDefault();e.stopPropagation();var k=el.dataset.key,s=hwSpkSel(),i=s.indexOf(k);
 if(i<0)s.push(k);else s.splice(i,1);hwSet(hwSpkKey(),s.length?s.join(","):"-");hwSpkPaint();hwAlarm();return false}
function hwSpkPaint(){var s=hwSpkSel();document.querySelectorAll(".spk").forEach(function(b){var on=s.indexOf(b.dataset.key)>=0;b.classList.toggle("on",on);
 b.title=on?HWT.spk_on:HWT.spk_off})}
function hwAlarmNow(){var s=hwSpkSel(),on=false;document.querySelectorAll(".hj-row[data-key]").forEach(function(r){if(+r.dataset.count>0&&s.indexOf(r.dataset.key)>=0)on=true});return on}
function hwVoice(vs,l){for(var i=0;i<vs.length;i++){if(vs[i].lang.replace("_","-").toLowerCase().indexOf(l)===0)return vs[i]}return null}
/* 목소리 목록을 미리 읽음 : Chrome 은 처음 부를 때 빈 목록 (nms syslog_mon.js 와 같은 방법) */
try{speechSynthesis.getVoices()}catch(e){}
/* hwAlarm : 켠 구분에 경보가 있으면 말함. test = 켬 을 누른 때 (경보가 없어도 "소리 켬" 한 번). 결과는 켬 옆 글 (hwSndLog).
   nms syslog_mon.js say() 와 같게 : 그 자리에서 바로 (누른 동작 안에서) cancel + speak 한 번, 한국어 목소리가 있으면 그것 아니면 브라우저 기본.
   경보마다 한 번 (11-25 사용자). hwUtt = 말하는 동안 잡아 둠 (Chrome 이 지역 변수 utterance 를 치우면 멈춘 채 남음) */
var hwUtt=null;
function hwAlarm(test){
 var m=document.getElementById("hw-alarm");if(!hwSoundOn||!m)return;
 var en=hwLang()==="en",now=hwAlarmNow();
 if(hwSndWait){hwSndLog(HWT.snd_wait);return}
 if(!now&&!test){hwSndLog("",HWT.snd_noalarm);return}
 var text=en?HWT.snd_alarm:(m.dataset.text||HWT.snd_alarm); /* 한국어 = 설정 alarm_text */
 if(!now)text=HWT.snd_on;
 /* alarm_sound 가 있으면 mp3 (11-25 사용자 : Mac Chrome 음성이 시작 안 함). mp3 = "하이제킹 발생" 소리이므로 경보가 있을 때만 냄.
    켬 을 눌렀는데 경보가 없으면 소리 없음 : mp3 를 소리 없이 한 번 틀었다 멈춤 (Safari 등 : 누른 동작 안에서 한 번 틀어야 나중에 남).
    11-25 사용자 : 경보 없이 mp3 가 나 경보로 오해 -> 삐 한 번으로 바꿨으나 삐도 빼 달라 함 */
 var sp=window.speechSynthesis,mp3=document.getElementById("hw-mp3");
 if(mp3){if(now)hwFallback(1);else{hwMp3Unlock(mp3);hwSndLog("",HWT.snd_on_none)}return}
 if(!sp){if(now)hwFallback(1);return} /* 음성 없는 브라우저 : 경보일 때만 삐 */
 try{
  sp.cancel();
  var u=new SpeechSynthesisUtterance(text),v=hwVoice(sp.getVoices(),en?"en":"ko"),done=false;
  u.lang=en?"en-US":"ko-KR";u.rate=1.0;u.volume=1.0;if(v)u.voice=v;
  u.onstart=function(){done=true;hwSndLog("",HWT.snd_spoke+(v?v.name:u.lang))};
  u.onend=function(){done=true;if(hwUtt===u)hwUtt=null};
  u.onerror=function(e){done=true;if(e.error!=="interrupted"&&e.error!=="canceled")hwSndLog(e.error||"error")};
  hwUtt=u;sp.speak(u);
  /* 4 초 안에 시작도 끝도 오류도 없음 = 이 브라우저 음성이 멈춤 -> 이번만 삐 소리 (다음 경보 때 다시 음성) */
  setTimeout(function(){if(done||hwUtt!==u)return;sp.cancel();if(now)hwFallback(1); /* 켬 시험 (경보 없음) 은 삐 없음 */
   hwSndLog(HWT.snd_novoice+sp.getVoices().length+", "+(v?v.name:"default")+")")},4000)
 }catch(e){hwSndLog("speech "+e);if(now)hwFallback(1)}}
/* hwFallback : 경보 소리 = alarm_sound mp3 (설정에 있으면 음성보다 먼저) 또는 삐 소리. 경보가 있을 때만 부름 */
function hwFallback(n){var a=document.getElementById("hw-mp3");
 if(a){a.muted=false;a.currentTime=0;a.play().then(function(){hwSndLog("",HWT.snd_mp3)}).catch(function(e){hwSndLog("mp3 "+e.name)});return}
 hwBeep(n,"")}
/* hwMp3Unlock : 소리 없이 한 번 틀었다 멈춤 (누른 동작 안에서. 뒤의 경보 때 브라우저가 막지 않게) */
function hwMp3Unlock(a){try{a.muted=true;var p=a.play();if(p)p.then(function(){a.pause();a.currentTime=0;a.muted=false}).catch(function(){a.muted=false})}catch(e){a.muted=false}}
/* hwBeep : 삐 소리 (높낮이 두 번 x n). msg = 결과 글 ("" = 음성 안 됨 글) */
function hwBeep(n,msg){
 if(!hwAC){hwSndLog(HWT.snd_nowa);return}
 try{hwAC.resume();var t=hwAC.currentTime+0.05;
  for(var i=0;i<n*2;i++){var o=hwAC.createOscillator(),g=hwAC.createGain();o.type="square";o.frequency.value=i%2?660:880;
   g.gain.setValueAtTime(0.0001,t);g.gain.exponentialRampToValueAtTime(0.25,t+0.02);g.gain.exponentialRampToValueAtTime(0.0001,t+0.35);
   o.connect(g);g.connect(hwAC.destination);o.start(t);o.stop(t+0.36);t+=i%2?0.6:0.4}
  hwSndLog("",msg||(HWT.snd_beep+hwAC.state+")"))}catch(e){hwSndLog("beep "+e)}}
/* 마지막 소리 결과 = 끔 / 켬 단추의 title (마우스를 올리면, 소리가 안 날 때 까닭 보기. 11-25 : 화면 글은 뺌). err = 실패 까닭, ok = 잘 된 내용 */
var hwSndMsg="";
function hwSndLog(err,ok){var t=new Date().toTimeString().slice(0,8);
 hwSndMsg=t+" "+(err?HWT.snd_fail+err:ok);hwTools()}
function hwRefresh(){
 if(document.activeElement&&document.activeElement.classList.contains("pgin"))return; /* 페이지 번호를 치는 중이면 이번엔 건너뜀 */
 fetch(location.href,{cache:"no-store",credentials:"same-origin"}).then(function(r){if(!r.ok)throw r.status;return r.text()}).then(function(h){
  var d=new DOMParser().parseFromString(h,"text/html"),lv=d.querySelectorAll("[data-live][id]");if(!lv.length)throw "no data-live"; /* 로그인 화면 등 */
  lv.forEach(function(n){var o=document.getElementById(n.id);if(o){o.innerHTML=n.innerHTML}});
  var f=d.querySelector(".nav-foot"),g=document.querySelector(".nav-foot");if(f&&g)g.textContent=f.textContent;
  hwSpkPaint();hwAlarm()}).catch(function(e){if(hwSoundOn)hwSndLog(HWT.snd_refresh_fail+e)})}

/* ---- 자동 새로 고침 (/watch, /suspects, 11-27 사용자 : 1 분, 켬 / 끔 = localStorage hw-auto, 없으면 켬) ----
   새로 읽지 않고 main.content 만 바꿈 (소리 / 메뉴 상태 그대로). 페이지 번호를 치는 중이거나 근거 글을 펴 본 중이면 이번엔 건너뜀 */
function hwAutoOn(){return hwGet("hw-auto","on")==="on"}
function hwAuto(on){hwSet("hw-auto",on?"on":"off");hwTools()}
function hwAutoTick(){
 if(!hwAutoOn())return;
 var a=document.activeElement;if(a&&a.classList&&a.classList.contains("pgin"))return;
 if(document.querySelector('.tagbtn[aria-expanded="true"]'))return;
 fetch(location.href,{cache:"no-store",credentials:"same-origin"}).then(function(r){if(!r.ok)throw r.status;return r.text()}).then(function(h){
  var d=new DOMParser().parseFromString(h,"text/html"),n=d.querySelector("main.content"),o=document.querySelector("main.content");if(!n||!o)return; /* 로그인 화면 등 */
  o.innerHTML=n.innerHTML;
  var f=d.querySelector(".nav-foot"),g=document.querySelector(".nav-foot");if(f&&g)g.textContent=f.textContent}).catch(function(){})}

/* ---- 위쪽 단추 글 ---- */
function hwTools(){ /* 고르기 칸 : 지금 것에 .on */
 function seg(id,v){var g=document.getElementById(id);if(g)g.querySelectorAll("button").forEach(function(b){var on=b.dataset.v===v;b.classList.toggle("on",on);b.setAttribute("aria-pressed",on)})}
 seg("seg-sound",hwSoundOn?"on":"off");var gs=document.getElementById("seg-sound");if(gs)gs.classList.toggle("wait",hwSoundOn&&hwSndWait);seg("seg-auto",hwAutoOn()?"on":"off");seg("seg-theme",hwThemeNow());
 var g=document.getElementById("seg-sound");if(g)g.title=hwSoundOn?(hwSndWait?HWT.snd_click:hwSndMsg):HWT.snd_press;
 hwSpkPaint()}
/* ---- 페이지 번호 칸 : Enter = 그 페이지로. 주소는 옆 이전 / 다음 링크 (프록시가 고친 href) 에서 페이지 값 (data-k, 0 부터) 만 바꿈 ---- */
document.addEventListener("keydown",function(ev){var i=ev.target;if(ev.key!=="Enter"||!i.classList||!i.classList.contains("pgin"))return;
 ev.preventDefault();var n=Math.round(+i.value),a=i.closest(".pager").querySelector("a.btn");if(!a||!(n>=1))return;
 n=Math.min(n,+i.max||n);var u=new URL(a.href,location.href);u.searchParams.set(i.dataset.k||"p",n-1);location.href=u.href});
/* ---- 화면 (view.go) : 고르기 단추 + 지금 화면을 이 페이지의 링크 / 양식에 붙임 (다른 화면으로 가도 따라다님, 주소로 다시 열기를 줄임) ---- */
/* hwSwap : 새로 읽지 않고 .app 만 바꿈 (11-26 사용자 : 소리 켬 중 화면을 고르면 새로 읽어 끔 으로 돌아감 = 브라우저는 누른 동작 없이 소리를 다시 허락 안 함).
   mp3 는 옛 것을 그대로 (Safari 는 누른 때 틀어 본 그 audio 만 나중에 소리). push = 주소 기록에 더함 (뒤로 = popstate 에서 다시 hwSwap). 실패하면 그냥 새로 읽음 */
function hwSwap(href,push){
 fetch(href,{cache:"no-store",credentials:"same-origin"}).then(function(r){if(!r.ok)throw r.status;return r.text()}).then(function(h){
  var d=new DOMParser().parseFromString(h,"text/html"),na=d.querySelector(".app"),oa=document.querySelector(".app");if(!na||!oa)throw "no .app"; /* 로그인 화면 등 */
  var mp3=document.getElementById("hw-mp3");
  if(push)history.pushState(null,"",href);
  oa.innerHTML=na.innerHTML;
  var nm=document.getElementById("hw-mp3");if(mp3&&nm)nm.replaceWith(mp3);
  document.title=d.title;
  hwTools();hwAlarm()}).catch(function(){location.href=href})}
window.addEventListener("popstate",function(){if(hwSoundOn)hwSwap(location.href,false);else location.reload()});
hwSoundInit();hwTools();
(function(){var r=+document.body.dataset.refresh||0;if(r>0)setInterval(hwRefresh,r*1000)})();
(function(){var g=document.getElementById("seg-auto"),r=g?+g.dataset.sec||0:0;if(r>0)setInterval(hwAutoTick,r*1000)})();
</script></body></html>{{end}}

{{define "pager"}}<div class="pager">{{if .Prev}}<a class="btn" href="{{.Prev}}">{{T "prev"}}</a>{{else}}<span class="btn off">{{T "prev"}}</span>{{end}}<span class="pg"><input class="pgin" type="number" min="1" max="{{.Pages}}" value="{{.Page}}" data-k="{{or .PKey "p"}}" aria-label="{{T "page"}}" title="{{T "page_help"}}"> / {{.Pages}}</span>{{if .Next}}<a class="btn" href="{{.Next}}">{{T "next"}}</a>{{else}}<span class="btn off">{{T "next"}}</span>{{end}}</div>{{end}}

{{define "index"}}{{template "head" .}}
<div id="lv-top" data-live>{{range .Stale}}<div class="note {{.Kind}}">{{icon "alert"}}<span>{{.Text}}</span></div>{{end}}
{{if .Total}}<div class="banner bad">{{icon "alert"}}<b>{{printf (T "d_detected") (print .Total)}}</b><span>{{.Names}}</span></div>
{{else}}<div class="banner ok">{{icon "check"}}<b>{{T "d_normal"}}</b><span>{{T "d_none"}}</span></div>{{end}}
<div id="hw-alarm" hidden data-def="{{.SpkDefault}}" data-spk-key="{{.SpkKey}}" data-text="{{.AlarmText}}"></div></div>
{{range .Embeds}}<section class="card embed-c" data-k="{{.Key}}"><div class="card-h">{{icon "chart"}}<span>{{.Title}}</span><span class="embed-b">{{with .Link}}<a class="btn" href="{{.}}" target="_blank" rel="noopener">{{T "new_win"}}</a>{{end}}<button type="button" class="btn" onclick="hwEmbed(this.closest('.embed-c'))"><span class="e-x">{{T "close_x"}}</span><span class="e-o">{{T "open"}}</span></button></span></div>
<div class="embed-w" style="--h:{{.Height}}px;--cut:{{.Cut}}px"><iframe class="embed" src="{{.URL}}" title="{{.Title}}"></iframe></div></section>{{end}}
{{if .Embeds}}<script>/* 닫아 둔 카드 : 읽자마자 닫음. hwGet / hwEmbed 는 아래 foot 에 있어 아직 없음 -> localStorage 를 바로 봄 */
document.querySelectorAll(".embed-c").forEach(function(c){var v;try{v=localStorage.getItem("hw-embed-"+c.dataset.k)}catch(e){}
 if(v!=="shut")return;var f=c.querySelector("iframe.embed");c.classList.add("shut");f.dataset.src=f.getAttribute("src");f.removeAttribute("src")})</script>{{end}}
<div id="lv-main" data-live><div class="hj">{{range .Rows}}
<div class="hj-row{{if .Count}} bad{{end}}" data-key="{{.Key}}" data-count="{{.Count}}">
 <div class="hj-left"><a class="hj-title" href="{{.Link}}"><span class="hj-top"><span class="hj-name">{{.Name}}<span class="spk" role="button" tabindex="0" data-key="{{.Key}}" onclick="return hwSpk(event,this)" onkeydown="if(event.key==='Enter')return hwSpk(event,this)" title="{{T "d_spk"}}">{{icon "spk"}}{{icon "spkoff"}}</span></span>{{if .Count}}<span class="count" title="{{T "d_count_t"}}">{{printf (T "n_cases") (inum .Count)}}</span>{{else}}{{icon "check"}}{{end}}</span>{{if not .World}}<small title="{{T "d_white_t"}}">Whitelist: {{inum .White}}</small>{{end}}</a>
 {{with .Pop}}<div class="hj-pop">{{template "tlchart" .}}</div>{{end}}</div>
 {{if .Tiles}}<div class="tiles">{{range .Tiles}}<a class="tile {{.Level}}" href="{{.Href}}"><span class="t-top"><span class="t-pfx">{{.Prefix}}<small>{{.Len}}</small></span><span class="t-n" title="{{T "d_routes_t"}}">{{printf (T "d_routes") .Alarms}}</span></span><span class="t-as"><b>{{.Origin}}</b></span><span class="t-sub">{{.Sub}}</span></a>{{end}}{{if .More}}<a class="tile more" href="{{.Link}}">{{printf (T "d_more") .More}}</a>{{end}}</div>
 {{else}}<div class="hj-none">{{T "d_none2"}}</div>{{end}}
</div>{{end}}</div>
{{if .Admin}}<section class="card"><div class="card-h">{{icon "pulse"}}<span>{{T "sys"}}</span><small>{{printf (T "sys_started") (at .St.Started) (ago .St.Started)}}</small></div>
<div class="stats">
 <div class="stat {{if .St.FeedUp}}ok{{else}}bad{{end}}"><span class="s-name">{{T "sys_feed"}}</span><span class="s-val">{{if .St.FeedUp}}{{T "connected"}}{{else}}{{T "disconnected"}}{{end}}</span><span class="s-sub" title="{{.St.FeedErr}}">{{if .St.FeedUp}}{{printf (T "sys_since") (ago .St.FeedSince) .St.Reconnects}}{{else}}{{.St.FeedErr}}{{end}}</span></div>
 <div class="stat {{if .St.Snapshot}}warn{{else}}ok{{end}}"><span class="s-name">{{T "snapshot"}}</span><span class="s-val">{{if .St.Snapshot}}{{T "receiving"}}{{else}}{{T "done"}}{{end}}</span><span class="s-sub">{{printf (T "n_lines") (num .St.SnapshotLines)}}{{if not .St.Snapshot}} · {{ago .St.SnapshotEnd}}{{end}}</span></div>
 <div class="stat {{if .St.Bad}}warn{{else}}ok{{end}}"><span class="s-name">{{T "sys_lines"}}</span><span class="s-val">{{num .St.Lines}}</span><span class="s-sub">{{printf (T "sys_add_del") (num .St.Adds) (num .St.Dels) (num .St.Bad)}}</span></div>
 <div class="stat"><span class="s-name">{{T "sys_open"}}</span><span class="s-val">{{inum .Open}}</span><span class="s-sub">{{printf (T "sys_open_close") (num .St.Opened) (num .St.Closed)}}</span></div>
 <div class="stat {{if .St.RPKIErr}}warn{{else}}ok{{end}}"><span class="s-name">{{T "sys_rpki"}}</span><span class="s-val">{{inum .VRPs}}<small>VRP</small></span><span class="s-sub" title="{{.St.RPKIErr}}">serial {{.St.RPKISerial}} · {{ago .St.RPKIOK}}</span></div>
 <div class="stat {{if .St.IRRErr}}warn{{else}}ok{{end}}"><span class="s-name">IRR</span><span class="s-val">{{inum .IRR}}<small>route</small></span><span class="s-sub" title="{{.St.IRRErr}}">{{ago .St.IRROK}}</span></div>
 <div class="stat {{if .St.HandoverErr}}warn{{else if .St.Upgrades}}ok{{end}}"><span class="s-name">{{T "sys_up"}}</span><span class="s-val">{{.St.Upgrades}}<small>{{T "times"}}</small></span><span class="s-sub" title="{{.St.HandoverErr}}">{{if .St.HandoverErr}}{{printf (T "sys_up_abort") .St.HandoverErr}}{{else if .St.Upgrades}}{{printf (T "sys_up_pause") (ago .St.Upgraded) .St.UpgradePause}}{{else}}{{T "sys_up_none"}}{{end}}</span></div>
 {{with or (and .St.JudgeNow.N .St.JudgeNow) .St.JudgeLast}}<div class="stat"><span class="s-name">{{T "sys_judge"}}</span><span class="s-val">{{if .N}}{{printf "%.2f" .Total}}<small>µs</small>{{else}}-{{end}}</span><span class="s-sub" title="{{printf (T "sys_judge_t") .Hour .N}}">{{if .N}}REG {{printf "%.2f" .REG}} · BGP {{printf "%.2f" .BGP}} · RPKI {{printf "%.2f" .RPKI}} · IRR {{printf "%.2f" .IRR}}{{else}}{{T "sys_judge_none"}}{{end}}</span></div>{{end}}
 <div class="stat {{if .St.MailErr}}bad{{end}}"><span class="s-name">{{T "mail"}}</span><span class="s-val">{{num .St.Mails}}<small>{{T "mails"}}</small></span><span class="s-sub" title="{{.St.MailErr}}">{{if .MailOn}}{{T "mail_on"}}{{else}}{{T "mail_off"}}{{end}}</span></div>
</div></section>{{end}}
</div>{{with .Mp3}}<audio id="hw-mp3" src="{{.}}" preload="auto"></audio>{{end}}
{{template "tljs"}}
<p class="foot">JSON : <a href="/api/status">/api/status</a> · <a href="/api/events?watch=1">/api/events</a> · <a href="/api/suspects">/api/suspects</a></p>
{{template "foot" .}}{{end}}

{{/* 근거 : 짧은 표시 단추 (누르면 다음 줄 tr.rx 를 엶) / 근거 글 한 줄씩 */}}
{{define "tagbtn"}}<button type="button" class="tagbtn" aria-expanded="false" onclick="hwMore(this)" title="{{T "show_ev"}}">{{range order .}}{{with tag .}}<span class="tag {{.Class}}">{{T .Label}}</span>{{end}}{{end}}</button>{{end}}
{{define "rlines"}}{{range .Lines}}<div class="rl">{{with tag .Text}}<span class="tag {{.Class}}">{{T .Label}}</span>{{end}}<span>{{rtext .Text}}</span></div>{{end}}{{end}}

{{/* (prefix, origin) 묶음 표 하나 (web.go susTable) : 감시 대역 화면 (/watch) 과 국제 (/suspects) 가 같이 씀.
   감시 대역 줄 (WCols) 은 감시 칸 3 개 + prefix 화면 링크, 국제 줄은 /check 링크. 기간 = BGP 테이블에 있던 시간 */}}
{{define "grow"}}<tr><td class="mono">{{if .WCols}}<a href="/prefix?cat={{.Cat}}&pr={{.Prefix}}&as={{.OriginNum}}">{{.Prefix}}</a>{{else}}<a href="/check?prefix={{.Prefix}}&origin={{.Origin}}">{{.Prefix}}</a>{{end}}</td><td class="mono b">{{if .WCols}}<a href="/watch?cat={{.Cat}}&v={{if contains .Prefix ":"}}6{{else}}4{{end}}&as={{.OriginNum}}">{{.Origin}}</a>{{else}}<a href="/suspects?v={{if contains .Prefix ":"}}6{{else}}4{{end}}&as={{.OriginNum}}" title="{{T "as_only"}}">{{.Origin}}</a>{{end}}</td><td class="nm">{{.OriginName}}</td><td class="n">{{.Routers}}</td><td class="n">{{.Peers}}</td><td class="mono path" title="{{.Path}}">{{.Path}}</td>{{if .WCols}}<td class="mono">{{.WPrefix}}</td><td class="mono">{{.WAS}}</td><td>{{.WDescr}}</td>{{end}}<td class="tm">{{.First}}</td><td class="n tm"{{with .Last}} title="{{printf (T "last_update") .}}"{{end}}>{{.Dur}}</td>{{if not .WCols}}<td class="tm">{{victim .Reasons}}</td>{{end}}<td>{{template "tagbtn" .Reasons}}</td></tr>
<tr class="rx" hidden><td colspan="{{if .WCols}}12{{else}}10{{end}}">{{template "rlines" (rl .Reasons .RScore)}}</td></tr>
{{end}}
{{define "gtable"}}<section class="card {{.Kind}}"><div class="card-h">{{icon .Icon}}<span>{{.Title}}</span><span class="pill">{{printf (T "n_total") (inum .Total)}}</span>{{if .Old}}<small>{{if .OldAt.IsZero}}{{T "old_notyet"}}{{else}}{{printf (T "old_asof") (at .OldAt)}}{{end}}</small>{{end}}{{if gt .Pages 1}}{{template "pager" .}}{{end}}</div>
{{if .Old}}<div class="card-b"><small class="tm">{{T "old_help"}}{{if .OldOver}}{{printf (T "old_over") (inum .OldOver)}}{{end}} JSON = <a href="/api/old-invalid">/api/old-invalid</a></small></div>{{end}}{{if .Aspa}}<div class="card-b"><small class="tm">{{T "aspa_help"}}{{if .OldOver}}{{printf (T "old_over") (inum .OldOver)}}{{end}} JSON = <a href="/api/aspa-invalid">/api/aspa-invalid</a></small></div>{{end}}
{{if .Rows}}<div class="tw"><table class="dt"><thead><tr>{{template "sorthead" .Heads}}</tr></thead><tbody>
{{range .Rows}}{{template "grow" .}}{{end}}</tbody></table></div>
{{if gt .Pages 1}}<div class="card-f">{{template "pager" .}}</div>{{end}}
{{else}}<div class="empty">{{if eq .Kind "bad"}}{{icon "check"}}{{T "d_none2"}}{{else}}{{T "none"}}{{end}}</div>{{end}}
</section>
{{end}}

{{/* 정렬 헤더 줄 (web.go headsOf) */}}
{{define "sorthead"}}{{range .}}<th{{if .On}} class="sorted"{{end}}{{with .Title}} title="{{T .}}"{{end}}>{{if .Href}}<a href="{{.Href}}">{{T .Name}}{{if .On}} {{if .Desc}}▼{{else}}▲{{end}}{{end}}</a>{{else}}{{T .Name}}{{end}}</th>{{end}}{{end}}

{{define "watch"}}{{template "head" .}}
<div class="tabs"><a{{if eq .V "all"}} class="on"{{end}} href="/watch?cat={{.Cat}}&v=all">IPv4 + IPv6</a><a{{if eq .V "4"}} class="on"{{end}} href="/watch?cat={{.Cat}}&v=4">IPv4</a><a{{if eq .V "6"}} class="on"{{end}} href="/watch?cat={{.Cat}}&v=6">IPv6</a></div>
{{with .Filter}}<div class="note info">{{T "filter_pre"}}<b class="mono">{{.}}</b> {{T "filter_post"}} <a href="/watch?cat={{$.Cat}}&v={{$.V}}">{{T "show_all"}}</a></div>{{end}}
{{range .Tables}}{{template "gtable" .}}{{end}}
{{template "foot" .}}{{end}}

{{define "hhead"}}<th>Prefix</th><th>Origin</th><th>Org Name</th><th>Router</th><th>Peer IP</th><th>Peer AS</th><th>Peer Name</th><th>AS Path</th>{{if not .}}<th>{{T "w_prefix"}}</th><th>{{T "w_as"}}</th><th>{{T "name"}}</th>{{end}}<th>{{T "started"}}</th><th>{{T "ended"}}</th><th>{{T "end_why"}}</th><th>{{T "reasons"}}</th>{{end}}
{{define "hrow"}}<tr><td class="mono">{{if .NoW}}<a href="/check?prefix={{.Prefix}}&origin={{.OriginNum}}">{{.Prefix}}</a>{{else}}<a href="/prefix?cat={{.Cat}}&pr={{.Prefix}}&as={{.OriginNum}}">{{.Prefix}}</a>{{end}}</td><td class="mono b">{{if .NoW}}<a href="/suspects?v={{if contains .Prefix ":"}}6{{else}}4{{end}}&as={{.OriginNum}}" title="{{T "as_only"}}">{{.Origin}}</a>{{else}}{{.Origin}}{{end}}</td><td class="nm">{{.OriginName}}</td><td>{{.Router}}</td><td class="mono">{{.Peer}}</td><td class="mono">{{.PeerAS}}</td><td class="nm">{{.PeerName}}</td><td class="mono path" title="{{.Path}}">{{.Path}}</td>{{if not .NoW}}<td class="mono">{{.WPrefix}}</td><td class="mono">{{.WAS}}</td><td>{{.WDescr}}</td>{{end}}<td class="tm">{{.First}}</td><td class="tm">{{.End}}</td><td>{{.Why}}</td><td>{{template "tagbtn" .Reasons}}</td></tr>
<tr class="rx" hidden><td colspan="{{if .NoW}}12{{else}}15{{end}}">{{template "rlines" (rl .Reasons .RScore)}}</td></tr>
{{end}}

{{define "ihead"}}<th>Prefix</th><th>Origin</th><th>Org Name</th><th>Router</th><th>Peer IP</th><th>Peer AS</th><th>Peer Name</th><th>AS Path</th>{{if .}}<th>{{T "victim"}}</th>{{else}}<th>{{T "w_prefix"}}</th><th>{{T "w_as"}}</th><th>{{T "name"}}</th>{{end}}<th>{{T "started"}}</th><th>{{T "ended"}}</th><th>{{T "source"}}</th><th>{{T "reasons"}}</th>{{end}}
{{define "irow"}}<tr><td class="mono"><a href="/prefix?cat={{.Cat}}&pr={{.Prefix}}&as={{.OriginNum}}">{{.Prefix}}</a></td><td class="mono b">{{.Origin}}</td><td class="nm">{{.OriginName}}</td><td>{{.Router}}</td><td class="mono">{{.Peer}}</td><td class="mono">{{.PeerAS}}</td><td class="nm">{{.PeerName}}</td><td class="mono path" title="{{.Path}}">{{.Path}}</td>{{if eq .Cat 0}}<td class="tm">{{victim .Reasons}}</td>{{else}}<td class="mono">{{.WPrefix}}</td><td class="mono">{{.WAS}}</td><td>{{.WDescr}}</td>{{end}}<td class="tm">{{.First}}</td><td class="tm">{{.End}}</td><td class="nm">{{.Why}}</td><td>{{with .Reasons}}{{template "tagbtn" .}}{{end}}</td></tr>
{{if .Reasons}}<tr class="rx" hidden><td colspan="{{if eq .Cat 0}}13{{else}}15{{end}}">{{template "rlines" (rl .Reasons .RScore)}}</td></tr>{{end}}
{{end}}

{{/* 이력 화면 (prefix, origin) 묶음 줄 (webhist.go histRow). 실제 하이제킹 (real) 의 이유 칸 = 출처, 의심 근거 = 이력 화면에서 넣은 줄만 (nms 에서 옮긴 줄은 없음).
    hghead 값 realw = 국제 실제 하이제킹 (감시 Prefix / 등록 AS / 이름 대신 피해 AS 하나, 11-30 사용자) */}}
{{define "hghead"}}<th>Prefix</th><th>Origin</th><th>Org Name</th><th>{{T "routers"}}</th><th>{{T "peers"}}</th><th>{{T "path_ex"}}</th>{{if eq . "realw"}}<th>{{T "victim"}}</th>{{else if ne . "world"}}<th>{{T "w_prefix"}}</th><th>{{T "w_as"}}</th><th>{{T "name"}}</th>{{end}}<th>{{T "started"}}</th><th>{{T "ended"}}</th><th title="{{T "period_t"}}">{{T "period"}}</th>{{if eq . "world"}}<th>{{T "victim"}}</th>{{end}}<th>{{if or (eq . "real") (eq . "realw")}}{{T "source"}}{{else}}{{T "end_why"}}{{end}}</th><th>{{T "reasons"}}</th>{{end}}
{{define "hgrow"}}<tr>{{if .PickCol}}<td>{{with .Pick}}<input type="checkbox" name="it" value="{{.}}" aria-label="{{T "pick"}}">{{end}}</td>{{end}}<td class="mono">{{if or .End (eq .Kind "real")}}<a href="/history?k={{.Kind}}{{if eq .Kind "real"}}&cat={{if eq .Cat 0}}world{{else}}{{.Cat}}{{end}}{{end}}&pr={{.Prefix}}&as={{.OriginNum}}{{if eq .Kind "world"}}&ep={{.Ep}}{{end}}" title="{{T "h_lines_t"}}">{{.Prefix}}</a>{{else if eq .Kind "world"}}<a href="/check?prefix={{.Prefix}}&origin={{.OriginNum}}" title="{{T "open_chk_t"}}">{{.Prefix}}</a>{{else}}<a href="/prefix?cat={{.Cat}}&pr={{.Prefix}}&as={{.OriginNum}}" title="{{T "open_pfx_t"}}">{{.Prefix}}</a>{{end}}</td><td class="mono b">{{if eq .Kind "world"}}<a href="/suspects?v={{if contains .Prefix ":"}}6{{else}}4{{end}}&as={{.OriginNum}}" title="{{T "as_only"}}">{{.Origin}}</a>{{else}}{{.Origin}}{{end}}</td><td class="nm">{{.OriginName}}</td><td class="n">{{.Routers}}</td><td class="n">{{.Peers}}</td><td class="mono path" title="{{.Path}}">{{.Path}}</td>{{if and (eq .Kind "real") (eq .Cat 0)}}<td class="tm">{{victim .Reasons}}</td>{{else if ne .Kind "world"}}<td class="mono">{{.WPrefix}}</td><td class="mono">{{.WAS}}</td><td>{{.WDescr}}</td>{{end}}<td class="tm">{{.First}}</td><td class="tm">{{or .End (T "open_now")}}</td><td class="n tm">{{.Dur}}</td>{{if eq .Kind "world"}}<td class="tm">{{victim .Reasons}}</td>{{end}}<td class="nm">{{.Why}}</td><td>{{if or (ne .Kind "real") .Reasons}}{{template "tagbtn" .Reasons}}{{end}}</td></tr>
{{if or (ne .Kind "real") .Reasons}}<tr class="rx" hidden><td colspan="{{if or (eq .Kind "world") (and (eq .Kind "real") (eq .Cat 0))}}{{if .PickCol}}13{{else}}12{{end}}{{else}}{{if .PickCol}}15{{else}}14{{end}}{{end}}">{{template "rlines" (rl .Reasons .RScore)}}</td></tr>{{end}}
{{end}}

{{define "history"}}{{template "head" .}}
<div class="tabs"><a{{if not .V}} class="on"{{end}} href="/history?k={{.K}}&cat={{.CatQ}}">IPv4 + IPv6</a><a{{if eq .V "4"}} class="on"{{end}} href="/history?k={{.K}}&cat={{.CatQ}}&v=4">IPv4</a><a{{if eq .V "6"}} class="on"{{end}} href="/history?k={{.K}}&cat={{.CatQ}}&v=6">IPv6</a></div>
<div class="tabs"><a{{if eq .K "real"}} class="on"{{end}} href="/history?k=real&cat={{.CatQ}}&v={{.V}}">{{T "h_real"}}</a><a{{if eq .K "alert"}} class="on"{{end}} href="/history?k=alert&cat={{.CatQ}}&v={{.V}}">{{T "h_alert"}}</a><a{{if eq .K "white"}} class="on"{{end}} href="/history?k=white&cat={{.CatQ}}&v={{.V}}">{{T "h_white"}}</a></div>
{{if ne .K "world"}}<div class="tabs"><a{{if and (not .Cat) (not .World)}} class="on"{{end}} href="/history?k={{.K}}&v={{.V}}" title="{{T "h_kr_all_t"}}">{{T "h_kr_all"}}</a>{{range .Nav}}<a{{if eq $.Cat .Category}} class="on"{{end}} href="/history?k={{$.K}}&cat={{.Category}}&v={{$.V}}">{{.Name}}</a>{{end}}{{if .NavWorld}}<span class="tab-gap" aria-hidden="true"></span><a{{if .World}} class="on"{{end}} href="/history?k={{.K}}&cat=world&v={{.V}}" title="{{T "h_world_t"}}">{{T "nav_world"}}</a>{{end}}</div>{{end}}
{{with .Err}}<div class="note">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Msg}}<div class="note {{$.MsgKind}}">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Filter}}<div class="note info">{{T "filter_pre"}}<b class="mono">{{.}}</b> {{T "filter_post"}} <a href="/history?k={{$.K}}&cat={{$.CatQ}}&v={{$.V}}">{{T "show_all"}}</a></div>{{end}}
{{with .Detail}}<div class="note info"><b class="mono">{{$.Pr}} AS{{$.AS}}</b> {{T "h_detail"}} <a href="{{$.Back}}">{{T "h_back"}}</a> · {{if eq $.K "world"}}<a href="/check?prefix={{$.Pr}}&origin={{$.AS}}">{{T "now_chk"}}</a>{{else}}<a href="/prefix?cat={{with .Rows}}{{(index . 0).Cat}}{{end}}&pr={{$.Pr}}&as={{$.AS}}">{{T "now_pfx"}}</a>{{end}}</div>
<section class="card{{if eq .Kind "real"}} bad{{end}}"><div class="card-h">{{icon .Icon}}<span>{{.Title}}</span><span class="pill">{{printf (T "n_rows_total") (inum .Total)}}</span>{{if gt .Pages 1}}{{template "pager" .}}{{end}}</div>
{{if .Rows}}<div class="tw"><table class="dt"><thead><tr>{{if eq .Kind "real"}}{{template "ihead" $.RealW}}{{else}}{{template "hhead" (eq .Kind "world")}}{{end}}</tr></thead><tbody>
{{if eq .Kind "real"}}{{range .Rows}}{{template "irow" .}}{{end}}{{else}}{{range .Rows}}{{template "hrow" .}}{{end}}{{end}}</tbody></table></div>
{{if gt .Pages 1}}<div class="card-f">{{template "pager" .}}</div>{{end}}
{{else}}<div class="empty">{{T "none"}}</div>{{end}}
</section>
{{if $.GraphN}}<section class="card"><div class="card-h">{{icon "graph"}}<span>{{T "graph"}}</span><small>{{printf (T "graph_help_h") $.GraphN}}</small></div><div class="tw gw">{{$.Graph}}</div></section>{{end}}{{end}}
{{with .Table}}{{template "hgtable" .}}{{end}}
{{template "foot" .}}{{end}}

{{/* 발생 추이 (webtime.go) : 구분별 시간축 건수, 막대를 누르면 그 칸에 열려 있던 묶음 */}}
{{define "timeline"}}{{template "head" .}}
<div class="tabs">{{range .Tabs}}<a{{if .On}} class="on"{{end}} href="{{.Href}}">{{.Name}}</a>{{end}}</div>
{{with .Err}}<div class="note">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{if .Partial}}<div class="note">{{icon "alert"}}<span>{{printf (T "tl_partial") (inum .Rows)}}</span></div>{{end}}
<div class="tl-head"><b>{{.From}} ~ {{.To}}</b><small>{{printf (T "tl_help") .Step}}</small>
<span class="pager"><a class="btn" href="{{.Prev}}">{{T "earlier"}}</a>{{if .Next}}<a class="btn" href="{{.Next}}">{{T "later"}}</a><a class="btn" href="{{.NowLink}}">{{T "now"}}</a>{{else}}<span class="btn off">{{T "later"}}</span>{{end}}</span></div>
{{range .Charts}}{{template "tlchart" .}}{{end}}
<div id="tl-list"></div>{{with .Table}}{{template "hgtable" .}}{{end}}
{{template "tljs"}}
{{template "foot" .}}{{end}}

{{/* 선 그래프 한 장 (webtime.go tlChart : 발생 추이 화면 + 대시보드 마우스 그래프) */}}
{{define "tlchart"}}<section class="card"><div class="card-h">{{icon "chart"}}<span>{{.Title}}</span></div>
<div class="tl-legend">{{range .Lines}}<a class="k{{.Color}}" href="{{.Link}}"><i></i>{{.Name}}<small>{{printf (T "tl_max") (inum .Max)}}</small></a>{{end}}</div>
<div class="tl-chart"><div class="tl-y">{{range .Y}}<span style="{{.Style}}">{{.Text}}</span>{{end}}</div>
<div class="tl-plot" data-href="{{.Href}}" data-start="{{.Start}}" data-step="{{.Step}}" data-n="{{.N}}" data-vals="{{.Vals}}" data-names="{{.Names}}" data-colors="{{range $i, $l := .Lines}}{{if $i}},{{end}}{{$l.Color}}{{end}}"
 onclick="hwTL(event,this)" onmousemove="hwTLm(event,this)" onmouseleave="hwTLx(this)">{{.SVG}}<div class="tl-guide" hidden></div><div class="tl-tip" hidden></div></div></div>
<div class="tl-chart ax"><span></span><div class="tl-axis">{{range .Ticks}}<span style="{{.Style}}">{{.Text}}</span>{{end}}</div></div></section>{{end}}
{{define "tljs"}}<script>/* 발생 추이 : 누른 / 마우스 자리의 칸 (i) = 칸 시각 start + i*step */
function hwTLi(e,s){var b=s.getBoundingClientRect(),n=+s.dataset.n;return Math.min(n-1,Math.max(0,Math.floor((e.clientX-b.left)/b.width*n)))}
function hwTL(e,s){location.href=s.dataset.href+"&t="+(+s.dataset.start+hwTLi(e,s)*s.dataset.step)+"#tl-list"}
function hwTLt(u){var d=new Date(u*1000),p=function(x){return("0"+x).slice(-2)};return p(d.getMonth()+1)+"-"+p(d.getDate())+" "+p(d.getHours())+":"+p(d.getMinutes())}
function hwTLm(e,s){if(!s.hwV){s.hwV=JSON.parse(s.dataset.vals);s.hwN=JSON.parse(s.dataset.names);s.hwC=s.dataset.colors.split(",")}
 var i=hwTLi(e,s),n=+s.dataset.n,t0=+s.dataset.start+i*s.dataset.step,g=s.querySelector(".tl-guide"),tip=s.querySelector(".tl-tip");
 g.hidden=false;g.style.left=((i+.5)/n*100)+"%";
 tip.textContent="";var h=document.createElement("b");h.textContent=hwTLt(t0)+" ~ "+hwTLt(t0+ +s.dataset.step).slice(6);tip.appendChild(h);
 s.hwV.forEach(function(v,k){var r=document.createElement("div"),c=document.createElement("i"),nm=document.createElement("em"),x=document.createElement("span");
  r.className="k"+s.hwC[k];nm.style.fontStyle="normal";nm.textContent=s.hwN[k];x.textContent=v[i];r.append(c,nm,x);tip.appendChild(r)});
 tip.hidden=false;var b=s.getBoundingClientRect(),px=e.clientX-b.left;
 if(px>b.width/2){tip.style.left="";tip.style.right=(b.width-px+12)+"px"}else{tip.style.right="";tip.style.left=(px+12)+"px"}}
function hwTLx(s){s.querySelector(".tl-guide").hidden=true;s.querySelector(".tl-tip").hidden=true}</script>{{end}}

{{/* 이력 묶음 표 (이력 화면 + 국제 화면의 닫힌 국제 의심) */}}
{{define "hgtable"}}<section class="card{{if eq .Kind "real"}} bad{{end}}"><div class="card-h">{{icon .Icon}}<span>{{.Title}}</span><span class="pill">{{printf (T "n_total") (inum .Total)}}</span><small>{{printf (T "hg_sub") (inum .Lines)}}</small>{{if gt .Pages 1}}{{template "pager" .}}{{end}}</div>
{{if .Rows}}{{if .Pick}}<form method="post" action="/history" onsubmit="if(!this.querySelector('input[name=it]:checked')){alert('{{T "hg_none_q"}}');return false}return confirm(this.dataset.q)" data-q="{{if eq .Pick "add"}}{{T "hg_add_q"}}{{else}}{{T "hg_del_q"}}{{end}}"><input type="hidden" name="action" value="real_{{.Pick}}"><input type="hidden" name="cat" value="{{.PickCat}}">
<div class="card-b" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">{{if eq .Pick "add"}}<input name="note" maxlength="200" placeholder="{{T "hg_memo"}}" style="min-width:240px"><button class="btn" type="submit">{{T "hg_add"}}</button><small class="tm">{{T "hg_add_note"}}</small>{{else}}<button class="btn" type="submit">{{T "hg_del"}}</button><small class="tm">{{T "hg_del_note"}}</small>{{end}}</div>{{end}}
<div class="tw"><table class="dt"><thead><tr>{{if .Pick}}<th><input type="checkbox" aria-label="{{T "pick_all"}}" title="{{T "pick_page"}}" onclick="var c=this.checked;this.closest('form').querySelectorAll('input[name=it]').forEach(function(x){x.checked=c})"></th>{{end}}{{if .Heads}}{{template "sorthead" .Heads}}{{else}}{{template "hghead" (or .Head .Kind)}}{{end}}</tr></thead><tbody>
{{range .Rows}}{{template "hgrow" .}}{{end}}</tbody></table></div>{{if .Pick}}</form>{{end}}
{{if gt .Pages 1}}<div class="card-f">{{template "pager" .}}</div>{{end}}
{{else}}<div class="empty">{{T "none"}}</div>{{end}}
</section>{{end}}

{{/* 로그인 (weblogin.go) = 메뉴 / 머리 없이 로그인만 (12-02). 단계 없음 = ID / 비밀번호, otp = 코드, otpset = QR 등록 + 코드 */}}
{{define "login"}}<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<script>try{var t=localStorage.getItem("hw-theme");if(t)document.documentElement.dataset.theme=t}catch(e){}</script>
<title>{{.Title}} · hijackwatch</title>
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<style>{{template "css"}}</style></head><body class="auth">
<main class="auth-main"><div class="auth-box">
{{if .Step}}<div class="auth-mark">{{icon "shield"}}</div>
<h1>{{if eq .Step "otpset"}}{{T "otp_set"}}{{else}}{{T "otp_title"}}{{end}}</h1>
<p class="auth-sub">{{.ID}} · {{T "otp_sub"}}</p>
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{if eq .Step "otpset"}}<p class="auth-help">{{T "otp_help"}}</p>{{.QR}}<p class="auth-help">{{T "otp_key"}}</p><p class="secret">{{.Secret}}</p>{{end}}
<form id="otpf" method="post" action="/login"><input type="hidden" name="step" value="otp"><input type="hidden" name="code" value="">
<div class="otp-cells" role="group" aria-label="{{T "otp_6"}}">{{range $i := 6}}<input name="c" inputmode="numeric" pattern="[0-9]" required autocomplete="{{if eq $i 0}}one-time-code{{else}}off{{end}}"{{if eq $i 0}} autofocus{{end}}>{{end}}</div>
<button type="submit" class="auth-btn">{{T "otp_verify"}}</button></form>
<form class="auth-link" method="post" action="/login"><input type="hidden" name="step" value="cancel"><button type="submit">{{T "lg_other"}}</button></form>
<script>
/* OTP 6 칸 : 숫자 하나씩, 다음 칸으로 넘어감, 붙여넣기 / 앱 자동 채우기 (첫 칸에 6 자리) 는 나눠 넣음, 6 칸이 다 차면 바로 보냄 */
(function(){var f=document.getElementById("otpf"),c=f.querySelectorAll(".otp-cells input"),sent=false;
function fill(i,s){s=s.replace(/[^0-9]/g,"");for(var k=0;k<s.length&&i<c.length;k++,i++)c[i].value=s[k];c[Math.min(i,c.length-1)].focus();done()}
function done(){var v="";c.forEach(function(x){v+=x.value});if(v.length===c.length&&!sent){sent=true;f.code.value=v;f.querySelector(".auth-btn").disabled=true;f.submit()}}
c.forEach(function(x,i){
 x.addEventListener("input",function(){var s=x.value;x.value="";fill(i,s)});
 x.addEventListener("keydown",function(e){if(e.key==="Backspace"&&!x.value&&i>0){c[i-1].value="";c[i-1].focus();e.preventDefault()}else if(e.key==="ArrowLeft"&&i>0){c[i-1].focus();e.preventDefault()}else if(e.key==="ArrowRight"&&i<c.length-1){c[i+1].focus();e.preventDefault()}});
 x.addEventListener("paste",function(e){var s=(e.clipboardData||window.clipboardData).getData("text");e.preventDefault();fill(i,s)});
 x.addEventListener("focus",function(){x.select()})});
f.addEventListener("submit",function(){var v="";c.forEach(function(x){v+=x.value});f.code.value=v;sent=true})})();
</script>
{{else}}<div class="auth-mark"><img src="logo.svg" alt=""></div>
<h1>hijackwatch</h1>
<p class="auth-sub">{{T "lg_sub"}}</p>
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
<form method="post" action="/login"><input type="hidden" name="step" value="pw">
<div class="auth-in">{{icon "user"}}<input name="id" value="{{.ID}}" placeholder="{{T "lg_id"}}" aria-label="{{T "lg_id"}}" autocomplete="username" autocapitalize="none" required{{if not .ID}} autofocus{{end}}></div>
<div class="auth-in">{{icon "lock"}}<input name="pw" type="password" placeholder="{{T "password"}}" aria-label="{{T "password"}}" autocomplete="current-password" required{{if .ID}} autofocus{{end}}></div>
<label class="auth-opt"><input type="checkbox" name="long" value="1"{{if .Long}} checked{{end}}>{{T "lg_keep"}}</label>
<button type="submit" class="auth-btn">{{T "login"}}</button></form>{{end}}
</div></main>
{{with .Notice}}<footer class="auth-warn">{{range .}}<p>{{.}}</p>{{end}}</footer>{{end}}
</body></html>{{end}}

{{define "password"}}{{template "head" .}}
<section class="card login"><div class="card-h">{{icon "user"}}<span>{{T "pw_change"}}</span><small>{{.Me.ID}}</small></div>
<div class="card-b">{{if .Reset}}<div class="note">{{icon "alert"}}<span>{{T "pw_temp"}}</span></div>{{end}}
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
<form class="form" method="post" action="/password">
{{if not .Reset}}<label>{{T "pw_now"}}<input name="old" type="password" autocomplete="current-password" required></label>{{end}}
<label>{{T "pw_new"}}<input name="new" type="password" autocomplete="new-password" minlength="8" required></label>
<label>{{T "pw_new2"}}<input name="new2" type="password" autocomplete="new-password" minlength="8" required></label>
<button type="submit">{{T "change"}}</button></form>
<p class="tm" style="margin:10px 0 0">{{T "pw_note"}}</p></div></section>
{{template "foot" .}}{{end}}

{{/* 계정 관리 (webusers.go, Admin) */}}
{{define "users"}}{{template "head" .}}
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Msg}}<div class="note info">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Secret}}<section class="card"><div class="card-h">{{icon "alert"}}<span>{{T "u_once"}}</span></div><div class="card-b"><p class="secret">{{.}}</p></div></section>{{end}}
{{if not .AuthOn}}<div class="note">{{icon "alert"}}<span>{{T "u_authoff"}}</span></div>{{end}}
<section class="card"><div class="card-h">{{icon "user"}}<span>{{T "u_new"}}</span></div>
<div class="card-b"><form class="form" method="post" action="/users"><input type="hidden" name="action" value="add">
<label>ID<input name="id" size="16" pattern="[a-z0-9][a-z0-9._\-]{1,31}" required></label>
<label>{{T "name"}}<input name="name" size="16"></label>
<label>{{T "kind"}}<select name="kind"><option value="person">{{T "u_person_l"}}</option><option value="group">{{T "u_group_l"}}</option><option value="token">{{T "u_token_l"}}</option></select></label>
<label>{{T "role"}}<select name="role"><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></select></label>
<label>{{T "u_group_op"}}<select name="group">{{range .Groups}}<option value="{{.Key}}">{{.Key}} ({{.Name}})</option>{{end}}</select></label>
<button type="submit">{{T "create"}}</button></form>
<p class="tm" style="margin:10px 0 0">{{T "u_help"}}</p></div></section>
<section class="card"><div class="card-h">{{icon "user"}}<span>{{T "nav_users"}}</span><span class="pill">{{printf (T "n_items") (len .Rows)}}</span></div>
<div class="tw"><table class="dt acct"><thead><tr><th>ID</th><th>{{T "name"}}</th><th>{{T "kind"}}</th><th>{{T "u_role_group"}}</th><th>OTP</th><th>{{T "status"}}</th><th>{{T "u_last"}}</th><th>{{T "u_created"}}</th><th>{{T "u_actions"}}</th></tr></thead><tbody>
{{range .Rows}}<tr><td class="mono b">{{.ID}}{{if .Self}} <small>{{T "u_me"}}</small>{{end}}</td><td>{{.Name}}</td><td>{{.KindText}}</td>
<td><form method="post" action="/users"><input type="hidden" name="action" value="role"><input type="hidden" name="id" value="{{.ID}}"><select name="role"{{if .Self}} disabled{{end}}>{{$r := .Role}}<option value="viewer"{{if eq $r "viewer"}} selected{{end}}>Viewer</option><option value="operator"{{if eq $r "operator"}} selected{{end}}>Operator</option><option value="admin"{{if eq $r "admin"}} selected{{end}}>Admin</option></select><select name="group"{{if .Self}} disabled{{end}}>{{$g := .Group}}{{range $.Groups}}<option value="{{.Key}}"{{if eq .Key $g}} selected{{end}}>{{.Key}}</option>{{end}}</select>{{if not .Self}}<button type="submit" class="btn">{{T "save"}}</button>{{end}}</form></td>
<td>{{if ne .Kind "person"}}-{{else if .OTP}}{{T "registered"}}{{else}}<span class="tm">{{T "not_yet"}}</span>{{end}}</td>
<td>{{if .Disabled}}<b>{{T "u_disabled"}}</b>{{else if .Locked}}{{printf (T "u_locked") .Locked}}{{else}}{{T "u_active"}}{{end}}</td><td class="tm">{{or .Last "-"}}</td><td class="tm">{{.Created}}</td>
<td>{{if .Token}}{{template "uact" (args "token" .ID (T "u_new_token") (T "u_new_token_q"))}}{{else if eq .Kind "group"}}{{template "uact" (args "reset_pw" .ID (T "u_new_pw") (T "u_new_pw_q"))}}{{else}}{{template "uact" (args "reset_pw" .ID (T "u_reset_pw") (T "u_reset_pw_q"))}} {{template "uact" (args "reset_otp" .ID (T "u_reset_otp") (T "u_reset_otp_q"))}}{{end}}
{{if .Locked}}{{template "uact" (args "unlock" .ID (T "u_unlock") "")}}{{end}}
{{if not .Self}}{{if .Disabled}}{{template "uact" (args "enable" .ID (T "u_enable") "")}}{{else}}{{template "uact" (args "disable" .ID (T "u_disable") (T "u_disable_q"))}}{{end}} {{template "uact" (args "delete" .ID (T "delete") (T "delete_q"))}}{{end}}</td></tr>{{end}}
</tbody></table></div></section>
{{template "foot" .}}{{end}}
{{define "uact"}}<form method="post" action="/users"{{with index . 3}} onsubmit="return confirm('{{.}}')"{{end}}><input type="hidden" name="action" value="{{index . 0}}"><input type="hidden" name="id" value="{{index . 1}}"><button type="submit" class="btn{{if eq (index . 0) "delete" "disable"}} danger{{end}}">{{index . 2}}</button></form>{{end}}

{{/* 설정 = 감시 목록 관리 (websettings.go) */}}
{{define "settings"}}{{template "head" .}}
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Msg}}<div class="note {{$.MsgKind}}">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{if .CatRows}}
<section class="card"><div class="card-h">{{icon "shield"}}<span>{{T "set_per_cat"}}</span><small>{{printf (T "set_sums") (inum .RegSum) (inum .WhiteSum)}}</small></div>
<div class="tw"><table class="dt"><thead><tr><th>{{T "no"}}</th><th>{{T "category"}}</th><th class="n">{{T "set_reg_l"}}</th><th class="n">{{T "set_white_l"}}</th></tr></thead><tbody>
{{range .CatRows}}<tr><td class="n">{{.Cat}}</td><td>{{.Name}}</td><td class="n"><a href="/settings?kind=reg&cat={{.Cat}}">{{inum .Reg}}</a></td><td class="n"><a href="/settings?kind=white&cat={{.Cat}}">{{inum .White}}</a></td></tr>{{end}}
</tbody></table></div><div class="card-b"><small class="tm">{{T "set_cat_help"}}</small></div></section>

<section class="card"><div class="card-h">{{icon "gear"}}<span>{{if .Form.ID}}{{printf (T "set_edit_n") .Form.ID}}{{else}}{{T "add"}}{{end}}</span>{{if .Form.ID}}<a class="btn" style="margin-left:auto" href="{{.Self}}">{{T "cancel"}}</a>{{end}}</div>
<div class="card-b">{{if not .Write}}<div class="note">{{icon "alert"}}<span>{{T "no_write"}}</span></div>{{end}}
<form class="form" method="post" action="/settings"><fieldset{{if not .Write}} disabled class="ro"{{end}} style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;border:0;padding:0;margin:0">
<input type="hidden" name="action" value="{{if .Form.ID}}update{{else}}add{{end}}">{{with .Form.ID}}<input type="hidden" name="id" value="{{.}}">{{end}}
<input type="hidden" name="f_kind" value="{{.Kind}}"><input type="hidden" name="f_cat" value="{{if .Cat}}{{.Cat}}{{end}}"><input type="hidden" name="f_v" value="{{.V}}"><input type="hidden" name="f_q" value="{{.Q}}">
<label>{{T "kind"}}<select name="wkind"{{if .Form.ID}} disabled{{end}}><option value="reg"{{if eq .Form.Kind "reg"}} selected{{end}}>{{T "set_reg_l"}}</option><option value="white"{{if eq .Form.Kind "white"}} selected{{end}}>{{T "set_white_l"}}</option></select></label>
{{if .Form.ID}}<input type="hidden" name="wkind" value="{{.Form.Kind}}">{{end}}
<label>Prefix<input name="prefix" value="{{.Form.Prefix}}" size="24" placeholder="1.2.3.0/24" required></label>
<label>AS<input name="asn" value="{{.Form.AS}}" size="10" placeholder="64500" required></label>
<label>{{T "category"}}<select name="wcat">{{range .Nav}}<option value="{{.Category}}"{{if eq .Category $.Form.Cat}} selected{{end}}>{{.Category}} {{.Name}}</option>{{end}}</select></label>
<label>{{T "descr"}}<input name="descr" value="{{.Form.Descr}}" size="36"></label>
<button type="submit">{{if .Form.ID}}{{T "update"}}{{else}}{{T "add"}}{{end}}</button>
</fieldset></form>
<p class="tm" style="margin:10px 0 0">{{T "set_help"}}</p></div></section>

<div class="tabs"><a{{if eq .Kind "reg"}} class="on"{{end}} href="/settings?kind=reg{{if .Cat}}&cat={{.Cat}}{{end}}">{{T "set_reg_l"}}</a><a{{if eq .Kind "white"}} class="on"{{end}} href="/settings?kind=white{{if .Cat}}&cat={{.Cat}}{{end}}">{{T "set_white_l"}}</a></div>
<section class="card"><div class="card-h">{{icon "search"}}<span>{{if eq .Kind "white"}}{{T "set_white"}}{{else}}{{T "set_reg"}}{{end}}</span><span class="pill">{{printf (T "n_rows") (inum .Total)}}</span>{{if gt .Pages 1}}{{template "pager" .}}{{end}}</div>
<div class="card-b"><form class="form" method="get" action="/settings"><input type="hidden" name="kind" value="{{.Kind}}">
<label>{{T "category"}}<select name="cat"><option value="">{{T "all"}}</option>{{range .CatRows}}<option value="{{.Cat}}"{{if eq .Cat $.Cat}} selected{{end}}>{{.Cat}} {{.Name}}</option>{{end}}</select></label>
<label>{{T "address"}}<select name="v"><option value="">{{T "all"}}</option><option value="4"{{if eq .V "4"}} selected{{end}}>IPv4</option><option value="6"{{if eq .V "6"}} selected{{end}}>IPv6</option></select></label>
<label>{{T "search"}}<input name="q" value="{{.Q}}" size="28" placeholder="{{T "set_q_ph"}}"></label>
<button type="submit">{{T "show"}}</button></form>
<p class="tm" style="margin:8px 0 0">{{T "set_q_help"}}</p></div>
{{if .Rows}}<div class="tw"><table class="dt"><thead><tr><th>#</th><th>Prefix</th><th>AS</th><th>Org Name</th><th>{{T "category"}}</th><th>{{T "descr"}}</th><th>{{T "registered"}}</th><th>{{T "evidence"}}</th><th></th></tr></thead><tbody>
{{range .Rows}}<tr><td class="n tm">{{.ID}}</td><td class="mono"><a href="/check?prefix={{.Prefix}}&origin=AS{{.AS}}">{{.Prefix}}</a></td><td class="mono b">AS{{.AS}}</td><td class="nm">{{index $.Names .AS}}</td>
<td>{{with index $.CatNames .Cat}}{{.}}{{else}}{{printf (T "cat_n") .Cat}}{{end}}</td><td>{{.Descr}}</td><td class="tm">{{.Time}}</td><td class="tm">{{.Who}}</td>
<td style="white-space:nowrap">{{if $.Write}}<a class="btn" href="{{$.Self}}&edit={{.ID}}">{{T "edit"}}</a> <form method="post" action="/settings" style="display:inline" onsubmit="return confirm('{{T "delete_q"}} {{.Kind}} {{.Prefix}} AS{{.AS}}')"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="f_kind" value="{{$.Kind}}"><input type="hidden" name="f_cat" value="{{if $.Cat}}{{$.Cat}}{{end}}"><input type="hidden" name="f_v" value="{{$.V}}"><input type="hidden" name="f_q" value="{{$.Q}}"><button type="submit" class="btn danger">{{T "remove"}}</button></form>{{end}}</td></tr>
{{end}}</tbody></table></div>
{{if gt .Pages 1}}<div class="card-f">{{template "pager" .}}</div>{{end}}
{{else}}<div class="empty">{{T "none"}}</div>{{end}}
</section>

<section class="card"><div class="card-h">{{icon "clock"}}<span>{{T "set_log"}}</span><small>watch_log</small></div>
{{if .Logs}}<div class="tw"><table class="dt"><thead><tr><th>{{T "time"}}</th><th>{{T "what"}}</th><th>{{T "kind"}}</th><th>Prefix</th><th>AS</th><th>{{T "category"}}</th><th>{{T "descr"}}</th><th>{{T "who"}}</th></tr></thead><tbody>
{{range .Logs}}<tr><td class="tm">{{.Time}}</td><td>{{.Action}}</td><td>{{.Kind}}</td><td class="mono">{{.Prefix}}</td><td class="mono">AS{{.AS}}</td><td>{{with index $.CatNames .Cat}}{{.}}{{else}}{{printf (T "cat_n") .Cat}}{{end}}</td><td class="nm" title="{{.Descr}}">{{.Descr}}</td><td class="mono tm">{{.Who}}</td></tr>{{end}}
</tbody></table></div>{{else}}<div class="empty">{{T "none"}}</div>{{end}}</section>
{{end}}
{{template "foot" .}}{{end}}

{{/* 국제 = 집중 감시 대역 밖 : /watch 와 같은 꼴 (IPv4 / IPv6, 표 두 개 = gtable) */}}
{{define "suspects"}}{{template "head" .}}
<div class="tabs"><a{{if eq .V "all"}} class="on"{{end}} href="/suspects?v=all">IPv4 + IPv6</a><a{{if eq .V "4"}} class="on"{{end}} href="/suspects?v=4">IPv4</a><a{{if eq .V "6"}} class="on"{{end}} href="/suspects?v=6">IPv6</a></div>
{{with .TL}}<div class="tl-pair">{{range .}}{{template "tlchart" .}}{{end}}</div>{{template "tljs"}}{{end}}
{{with .Filter}}<div class="note info">{{T "filter_pre"}}<b class="mono">{{.}}</b> {{T "filter_post"}} <a href="/suspects?v={{$.V}}">{{T "show_all"}}</a></div>{{end}}
{{range .Tables}}{{template "gtable" .}}{{end}}
{{with .ClosedErr}}<div class="note">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Closed}}{{template "hgtable" .}}{{end}}
{{template "foot" .}}{{end}}

{{define "invalid"}}{{template "head" .}}
<div class="tabs"><a{{if eq .V "all"}} class="on"{{end}} href="{{.Base}}?v=all">IPv4 + IPv6</a><a{{if eq .V "4"}} class="on"{{end}} href="{{.Base}}?v=4">IPv4</a><a{{if eq .V "6"}} class="on"{{end}} href="{{.Base}}?v=6">IPv6</a></div>
{{with .Filter}}<div class="note info">{{T "filter_pre"}}<b class="mono">{{.}}</b> {{T "filter_post"}} <a href="{{$.Base}}?v={{$.V}}">{{T "show_all"}}</a></div>{{end}}
{{range .Tables}}{{template "gtable" .}}{{end}}
{{template "foot" .}}{{end}}

{{define "check"}}{{template "head" .}}
<section class="card"><div class="card-b"><form class="form" method="get" action="/check">
<label>Prefix<input name="prefix" placeholder="1.2.3.0/24" value="{{.Prefix}}" size="24"></label>
<label>Origin AS<input name="origin" placeholder="AS64500" value="{{.Origin}}" size="12"></label>
<button type="submit">{{T "check"}}</button></form></div></section>
{{with .Err}}<div class="note">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Res}}<section class="card"><div class="verdict {{.Level}}"><div><div class="b mono">{{.Prefix}} {{.Origin}}</div><span class="badge {{.Level}}">{{if .Level}}{{.Level}}{{else}}{{T "not_suspect"}}{{end}}</span></div></div>
<dl class="kv"><dt>ROV</dt><dd class="mono">{{.RPKI}}</dd><dt>ASPA</dt><dd class="mono">{{if .ASPA}}{{.ASPA}}{{else}}-{{end}}</dd><dt>IRR</dt><dd class="mono">{{if .IRR}}{{.IRR}}{{else}}-{{end}}</dd>
<dt>{{T "evidence"}}</dt><dd>{{range .Reasons}}<div class="reason"><span>{{rtext .Text}} <span class="tm">({{.Code}})</span></span></div>{{else}}{{T "none"}}{{end}}</dd></dl></section>{{end}}
{{if .ListPrefix}}{{if not .Open}}{{if .Rows}}<div class="note info">{{icon "alert"}}<span>{{T "chk_db"}}</span></div>{{end}}{{end}}{{template "plist" .}}{{end}}
{{template "foot" .}}{{end}}

{{/* 한 prefix 의 건 목록 + AS Path 그래프 (prefix 화면, 경로 조회 화면). 쓰는 값 = ListPrefix, Rows, V, Graph, GraphN */}}
{{define "plist"}}<section class="card bad"><div class="card-h">{{icon "alert"}}<span>{{printf (T "pl_title") .ListPrefix}}</span><span class="pill">{{printf (T "n_items") (len .Rows)}}</span></div>
{{if .Rows}}<div class="tw"><table class="dt"><thead><tr><th>Prefix</th><th>Origin</th><th>Org Name</th><th>Router</th><th>Peer IP</th><th>Peer AS</th><th>Peer Name</th><th>AS Path</th><th>{{T "w_prefix"}}</th><th>{{T "w_as"}}</th><th>{{T "name"}}</th><th>{{T "started"}}</th><th>{{T "period"}}</th><th>{{T "status"}}</th><th>{{T "reasons"}}</th></tr></thead><tbody>
{{range .Rows}}<tr><td class="mono">{{.Prefix}}</td><td class="mono b">{{if .Watch}}<a href="/watch?cat={{.Cat}}&v={{$.V}}&as={{.OriginNum}}">{{.Origin}}</a>{{else}}<a href="/check?prefix={{.Prefix}}&origin={{.Origin}}">{{.Origin}}</a>{{end}}</td><td class="nm">{{.OriginName}}</td><td>{{.Router}}</td><td class="mono">{{.Peer}}</td><td class="mono">{{.PeerAS}}</td><td class="nm">{{.PeerName}}</td><td class="mono path" title="{{.Path}}">{{.Path}}</td><td class="mono">{{.WPrefix}}</td><td class="mono">{{.WAS}}</td><td>{{.WDescr}}</td><td class="tm">{{.First}}</td><td class="n tm"{{with .Last}} title="{{printf (T "last_update") .}}"{{end}}>{{.Dur}}</td><td>{{if .Why}}<span class="st-end">{{printf (T "closed_why") .Why}}</span>{{else if .White}}<span class="st-white">{{T "exception"}}</span>{{else}}<span class="st-open">{{T "open_now"}}</span>{{end}}</td><td>{{template "tagbtn" .Reasons}}</td></tr>
<tr class="rx" hidden><td colspan="{{if .NoW}}12{{else}}15{{end}}">{{template "rlines" (rl .Reasons .RScore)}}</td></tr>
{{end}}</tbody></table></div>{{else}}<div class="empty">{{icon "check"}}{{T "pl_none"}}</div>{{end}}
</section>
{{if .GraphN}}<section class="card"><div class="card-h">{{icon "graph"}}<span>{{T "graph"}}</span><small>{{printf (T "graph_help") .GraphN}}</small></div><div class="tw gw">{{.Graph}}</div></section>{{end}}
{{end}}

{{define "prefix"}}{{template "head" .}}
{{with .Err}}<div class="note bad">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Msg}}<div class="note {{$.MsgKind}}">{{icon "alert"}}<span>{{.}}</span></div>{{end}}
{{with .Recent}}<div class="note info">{{icon "clock"}}<span>{{.}}</span></div>{{end}}
{{if .MailResult}}<div class="note info">{{icon "mail"}}<div><b>{{T "p_mail_res"}}</b>{{range .MailResult}}<div>{{.}}</div>{{end}}</div></div>{{end}}
{{if .Prefix}}
<div class="actions"><a class="btn" href="/watch?cat={{.Cat}}&v={{.V}}">{{T "back_list"}}</a></div>
{{template "plist" .}}
{{with .MitigErr}}<div class="note bad">{{icon "alert"}}<span>{{printf (T "p_mitig_err") .}}</span></div>{{end}}
{{with .Mitig}}<section class="card"><div class="card-h">{{icon "tool"}}<span>{{.Title}}</span><small>{{T "p_copy_help"}}</small></div><div class="card-b mitig">
{{range .Blocks}}{{if eq .Kind "cfg"}}<div class="cfgw"><button type="button" class="btn copy" onclick="hwCopy(this)">{{icon "copy"}}<span data-ok="{{T "copied"}}">{{T "copy"}}</span></button><pre class="cfg" title="{{.Name}}">{{.Text}}</pre></div>{{else if eq .Kind "b"}}<p><b>{{.Text}}</b></p>{{else}}<p>{{.Text}}</p>{{end}}{{end}}
</div></section>{{end}}
{{if .Targets}}<section class="card"><div class="card-h">{{icon "mail"}}<span>{{T "p_mail_t"}}</span><small>{{T "p_mail_sub"}}{{if not .MailOn}}{{T "p_mail_offnote"}}{{end}}</small></div>
<div class="card-b"><details{{if .MailResult}} open{{end}}><summary class="btn">{{icon "mail"}}<span class="if-closed">{{T "p_mail_open"}}</span><span class="if-open">{{T "p_mail_close"}}</span></summary>
{{if not .Write}}<div class="note">{{icon "alert"}}<span>{{T "p_no_send"}}</span></div>{{end}}
<form class="form-mail" method="post" action="/prefix" onsubmit="return confirm('{{T "p_send_q"}}');"><fieldset{{if not .Write}} disabled class="ro"{{end}}>
<input type="hidden" name="action" value="hijack_mail"><input type="hidden" name="cat" value="{{.Cat}}"><input type="hidden" name="pr" value="{{.Prefix}}"><input type="hidden" name="as" value="{{.AS}}">
<div class="tw"><table class="dt mailt"><thead><tr><th>{{T "select"}}</th><th>{{T "category"}}</th><th>AS</th><th>Name</th><th>{{T "p_mail_addr"}}</th></tr></thead><tbody>
{{range .Targets}}<tr><td><input type="checkbox" name="mail_as" value="{{.AS}}"{{if and .Emails (not $.MailResult)}} checked{{end}}><input type="hidden" name="mail_role_{{.AS}}" value="{{.Role}}"></td>
<td><span class="badge {{.Role}}">{{if eq .Role "origin"}}{{T "p_origin_role"}}{{else}}{{T "p_path_role"}}{{end}}</span></td><td class="mono"><a href="https://bgp.tools/as/{{.AS}}" target="_blank" rel="noopener">AS{{.AS}}</a></td><td class="nm">{{.Name}}</td>
<td><input class="mono mto" name="mail_to_{{.AS}}" value="{{join .Emails ", "}}" placeholder="{{T "p_no_addr"}}"></td></tr>
{{end}}</tbody></table></div>
<label class="field">{{T "p_subject"}}<input name="mail_subject" value="{{.MailSubject}}"></label>
<div class="grid2"><label class="field">{{T "p_body_origin"}}<textarea name="mail_origin" rows="22">{{.MailOrigin}}</textarea></label><label class="field">{{T "p_body_path"}}<textarea name="mail_transit" rows="22">{{.MailTransit}}</textarea></label></div>
<div class="form-actions"><button type="submit" class="btn danger">{{icon "mail"}}{{T "p_send"}}</button></div>
</fieldset></form></details></div></section>{{end}}
<section class="card"><div class="card-h">{{icon "shield"}}<span>{{if .White}}{{T "p_is_white"}}{{else}}{{T "p_to_white"}}{{end}}</span></div>
<div class="card-b">{{if not .Write}}<div class="note">{{icon "alert"}}<span>{{T "no_write"}}</span></div>{{end}}
<form class="form" method="post" action="/prefix"><fieldset{{if not .Write}} disabled class="ro"{{end}} style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end">
<input type="hidden" name="cat" value="{{.Cat}}"><input type="hidden" name="pr" value="{{.Prefix}}"><input type="hidden" name="as" value="{{.AS}}">
{{with .White}}<input type="hidden" name="action" value="white_delete"><input type="hidden" name="wcat" value="{{.Category}}">
<label>Prefix<input name="ip" value="{{.Prefix}}" size="24" readonly></label><label>ASN<input name="wa" value="{{.AS}}" size="12" readonly></label><label>{{T "p_wname"}}<input name="name" value="{{.Name}}" size="30" readonly></label>
<button type="submit" class="danger">{{T "p_white_del"}}</button>
{{else}}<input type="hidden" name="action" value="white_register">
<label>Prefix<input name="ip" value="{{$.Prefix}}" size="24"></label><label>ASN<input name="wa" value="{{if $.AS}}{{$.AS}}{{end}}" size="12"></label><label>{{T "p_wname"}}<input name="name" value="{{$.WhiteName}}" size="30"></label>
<button type="submit">{{T "p_white_add"}}</button>{{end}}
</fieldset></form></div></section>
{{with .Real}}<section class="card bad"><div class="card-h">{{icon "clock"}}<span>{{T "p_real"}}</span><span class="pill">{{printf (T "n_items") .Total}}</span></div>
<div class="tw"><table class="dt"><thead><tr>{{template "ihead" false}}</tr></thead><tbody>{{range .Rows}}{{template "irow" .}}{{end}}</tbody></table></div></section>{{end}}
{{with .Closed}}<section class="card"><div class="card-h">{{icon .Icon}}<span>{{.Title}}</span><span class="pill">{{printf (T "n_all") (inum .Total)}}</span></div>
<div class="tw"><table class="dt"><thead><tr>{{template "hhead" false}}</tr></thead><tbody>{{range .Rows}}{{template "hrow" .}}{{end}}</tbody></table></div></section>{{end}}
{{with .Sent}}<section class="card"><div class="card-h">{{icon "mail"}}<span>{{T "p_sent"}}</span></div>
<div class="tw"><table class="dt"><thead><tr><th>{{T "time"}}</th><th>AS</th><th>{{T "category"}}</th><th>{{T "to"}}</th><th>{{T "result"}}</th><th>{{T "from"}}</th></tr></thead><tbody>
{{range .}}<tr><td class="tm">{{.Time}}</td><td class="mono">{{.AS}}</td><td>{{.Role}}</td><td class="mono">{{.To}}</td><td>{{.Result}}</td><td class="mono">{{.Who}}</td></tr>{{end}}</tbody></table></div></section>{{end}}
{{end}}
{{template "foot" .}}{{end}}
`
