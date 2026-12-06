# hijackwatch 판정 규칙 정리 (2026-11-27 기준)

BGP update 하나가 들어와서 하이제킹 의심으로 알림이 나가기까지 적용하는 규칙을 한곳에 모은 문서.
점수표와 조합표 전체는 [score.md](score.md), 모든 설정은 [config.md](config.md) (영어) 에 있다.

## 1. 판정 전에 거르는 경로

| 경로 | 처리 |
|---|---|
| default route (0.0.0.0/0, ::/0) | 받자마자 버림. 판정, 의심 건, 과거 BGP 이력, 지금 경로표에 넣지 않음. 옛 이력 파일에 남은 /0 도 덮는 이력 찾기에서 안 봄 |
| 내부 경로 (peer AS = 우리 AS, `[local] asn`) | `ibgp_routers` 로 정한 라우터의 것만 봄. 다른 라우터의 내부 경로, AS Path 길이 0, 사설 AS (64496 ~ 65535) origin 은 안 봄 |
| 블랙홀 community (`[local] blackhole` : 예 65535:666, 64500:666, `*:666` 꼴 = 뒤 값만) | 판정하지 않고, 같은 열쇠의 열린 건을 닫음 |
| 다른 peer 가 같은 (prefix, origin) 을 블랙홀로 가짐 (11-28) | community 가 없어도 블랙홀. 그 블랙홀 경로가 처음 오면 같은 (prefix, origin) 의 열린 건도 닫음 |
| del (철회) | 판정하지 않고, 같은 열쇠의 열린 건을 닫음 |
| 다른 peer 가 같은 (prefix, origin) 을 감시 대역 주인 AS 를 거쳐 가짐 (11-28) | 판정은 하되 REG Mismatch 대신 "감시 대역 주인 경유" (0 점, 하이제킹 아님). 그 주인 경유 경로가 처음 오면 같은 (prefix, origin) 의 열린 건도 닫음 (owner:<AS>). 주인 경유 경로가 모두 없어지면 그 뒤 오는 update 부터 다시 Mismatch (받아 둔 경로는 그 peer 가 다시 보낼 때). 공격자가 AS Path 에 주인 AS 를 넣으면 같은 (prefix, origin) 의 다른 경로까지 숨겨짐 |

## 2. 근거 네 가지

판정은 네 가지 근거를 보고 점수를 더한다. 매칭은 모두 **덮으면 됨** 이다. 경로와 같은 prefix 뿐 아니라 그것을 덮는 더 짧은 prefix 의 정보도 모두 본다 (Longest Match 아님).

| 근거 | 결과 | 점수 | 뜻 |
|---|---|---|---|
| REG (집중 감시 대역) | Mismatch | +100 | 등록 대역 안인데 origin 도 AS Path 도 등록 AS 가 아님 |
| | Owner Path (11-28) | 0 | Mismatch 일 경로인데 지금 다른 peer 에 같은 (prefix, origin) 이 등록 AS 를 거쳐 있음 = Mismatch 안 붙이고 하이제킹 아님 (아래 표) |
| | White | -100 | 예외 목록 (White List) 에 맞음 = Mismatch 를 지움 |
| | (Match / 대역 밖) | 0 | 근거 없음 |
| BGP (과거 이력) | New Origin | +200 | 덮는 prefix 에 다른 origin 이 있었고, 이 origin 은 known (24 시간) 미만 |
| | Unknown | +20 | known 미만으로만 봤거나 처음 보는 prefix, 또는 ROV Valid 인 새 origin, 또는 이전 origin 이 모두 사라진 새 origin (ROV Notfound + IRR None, 아래) |
| | Known | -60 | 덮는 prefix 에 이 origin 이 24 시간 넘게 있었음 (forget 14 일 안) |
| | Owner Path | 0 | New Origin 인데 덮는 이력의 다른 origin 이 이번 AS Path 에 있음 (아래 3 장) |
| ROV (해태 RPKI) | Invalid Origin | +80 | 덮는 VRP 는 있는데 origin 이 다름 |
| | Invalid Length | +60 | origin 은 맞는데 maxLength 보다 김 |
| | Notfound | 0 | 덮는 VRP 없음 |
| | Valid | -50 | ROA 가 이 origin 을 허락 |
| ASPA (해태, 12-03) | Invalid | 0 | AS_PATH 가 ASPA 에 어긋남 (route leak / 골짜기) 또는 AS_SET 있음. 보이기만 |
| | Unknown | 0 | ASPA 없는 hop 이 있음 |
| | Valid | 0 | AS_PATH 가 ASPA 에 맞음 (이웃이 우리 Transit `[aspa] providers` 면 downstream, 아니면 upstream, 규격 -32) |
| IRR (RIR 5 + RADB + NTTCOM) | Mismatch | +50 | 덮는 route 객체가 모두 다른 origin |
| | None | 0 | 덮는 route 객체 없음 |
| | Match | -20 | 덮는 route 객체 중 하나라도 이 origin |

과거 BGP 이력에서 알아 둘 것:
- 다른 origin 은 지난 `hist_days` (기본 30 일, 이력이 그보다 짧으면 쌓인 만큼) 동안 본 것을 찾는다.
- 이력은 시 단위로 쌓인다. 이력이 known (24 시간) 만큼 쌓이기 전에는 Unknown / New Origin 을 내지 않는다.
- ROV Valid 이면 New Origin 대신 Unknown 이다 (ROA 가 허락한 origin).
- **이전 origin 사라짐 (11-28) :** ROV Notfound 이고 IRR None 이며, 덮는 이력의 다른 origin 을 지금 가진 peer 가 하나도 없으면 New Origin 대신 Unknown 이다 (주인이 바뀐 것으로 봄). 예 : 198.18.162.0/24 가 AS64510 에서 AS64511 로 바뀜. 근거 글 = "… 모두 지금 없음 = ASxxx 로 바뀜 (ROV Notfound, IRR None 이라 새 origin 아님)". 봉수대 스냅숏을 받는 동안에는 지금 가진 peer 를 다 세지 못해 보지 않는다 (스냅숏 끝에 열린 건 모두 다시 판정).
  이전 origin 이 나중에 사라지면 (마지막 peer 가 철회) 1 분 안에 그 prefix 와 그 안의 열린 국제 하이제킹을 다시 판정해 닫는다 (종료 이유 "이전 origin 사라짐").
- **known 지남 (11-29) :** 판정은 update 때만 하므로, 판정 때 known 미만 (New Origin) 이던 경로는 update 가 없으면 그대로 남았다. 시마다 (이력 셈 뒤) 열린 국제 하이제킹을 다시 판정해, known 넘게 있게 된 경로는 BGP Known 이 되어 닫는다 (종료 이유 "known 지남"). 그 경로에 update 가 와서 BGP Known 이 되어 닫혀도 (같은 origin) 같은 이유다. known 지남으로 닫힌 국제 건은 이력 화면 국제 탭의 Whitelist 이력에 나온다 (하이제킹 의심 이력에는 안 나옴, 11-29 사용자).
- **ROA 생성 (12-01) :** 열린 건이 ROV invalid / not-found 였는데 다시 판정 (시마다 / update) 에서 ROV valid 가 되어 의심이 아니면 종료 이유 "ROA 생성 (ROV valid)" 이다 (known 지남이 먼저). 시마다 다시 판정에서 known 도 ROA 생성도 아닌 까닭으로 의심이 아니게 된 건은 "다시 판정 (의심 아님)" 이다 (전 = 모두 "known 지남").

## 3. 등급 = 하이제킹 규칙

**high (하이제킹)** 는 점수가 아니라 근거 조합으로 정한다. 다음을 모두 만족하면 high 다.

1. BGP **New Origin**
2. ROV **Invalid Origin / Invalid Length / Notfound** (Valid 가 아님)
3. IRR **Mismatch / None** (Match 가 아님. IRR 자료가 아직 없으면 None 으로 봄)

다음 경우는 위를 만족해도 하이제킹에서 뺀다.

- **긴 prefix 의 Invalid Length :** ROV Invalid Length 이고, 경로가 IPv4 /24 또는 IPv6 /48 보다 상세하다. 이런 경로는 보통 인터넷에 퍼지지 않는다.
- **원래 주인을 거쳐 온 경로 (Owner Path) :** 덮는 이력의 다른 origin 중 하나라도 이번 update 의 AS Path 에 있다. 예를 들어 원래 주인 AS 가 고객 AS 에 나눠 준 경우다. 화면 근거에 "AS Path 에 덮는 이력 origin ASxxx 있음 (하이제킹 아님)" 이 나온다.

REG (감시 대역) 는 이 규칙에 들어가지 않는다. 그래서 예외 표시가 바뀌어도 high 는 그대로다.

규칙에 맞지 않는 경로는 점수 합계로 등급을 정한다.

| 등급 | 기준 |
|---|---|
| high | 하이제킹 규칙에 맞음 (점수와 상관없음) |
| mid | 규칙 밖, 점수 70 이상 (200 이상이어도 mid) |
| low | 규칙 밖, 점수 0 ~ 69 |
| 의심 아님 | 규칙 밖, 점수 0 미만 |

## 4. 알림 (의심 건 열기)

의심 건의 열쇠는 (prefix, router, peer) 다. 화면은 (prefix, origin) 으로 묶어 보여 준다.

| 경로 | 의심 건을 여는 조건 | 메일 |
|---|---|---|
| 집중 감시 대역 안 (REG Mismatch) | 등급과 상관없이 늘 엶 | 보냄. White 면 예외 표로 가고 메일은 안 보냄 |
| 집중 감시 대역 밖 | `event_level` 이상 = 운영은 high 만 (하이제킹 규칙) | 보내지 않음. 대시보드 "국제" 줄과 /suspects 에 나옴 |

같은 (prefix, origin) 이 한 번 발생해 모두 닫힌 뒤 다시 열리면 발생 번호 (episode) 가 새로 붙는다. "종료된 하이제킹" 표는 발생마다 한 줄이다.

## 5. 의심 건 닫기

| 까닭 | 화면 글 |
|---|---|
| 그 경로의 del (철회) | 경로 철회 |
| 블랙홀 community | 블랙홀 |
| 같은 열쇠에 의심 아닌 update 가 옴 | Origin ASxxx 로 수신 |
| origin 이 바뀜 (새 origin 으로 다시 엶) | origin 바뀜 |
| 판 올리기 / 규칙 변경 뒤 다시 판정에서 의심 아님 | 다시 판정 (의심 아님) |
| peer down / 라우터 끊김 | peer down / 라우터 끊김 |
| 봉수대 스냅숏에 다시 나오지 않음 | 스냅숏에 없음 |
| 감시 목록이 바뀜 | 감시 목록 바뀜 |

## 6. 화면에서 보이는 것

- 웹 화면에는 점수가 없다. 칸, 정렬, 펼친 근거의 근거별 점수와 합계, 경로 조회의 큰 점수를 모두 뺐다.
- 등급 색 (high 빨강, mid 노랑) 과 의심 근거 글, 짧은 표시는 그대로다.
- 국제 화면 (/suspects 두 표, /invalid) 의 "피해 AS" 칸 = New Origin 근거의 덮는 이력 다른 origin (원래 주인으로 봄). New Origin 이 아니면 -.
- 짧은 표시 : REG Mismatch / REG White, BGP New Origin / BGP Unknown / BGP Known / BGP Owner Path, ROV Invalid Origin / Invalid Length / Notfound / Valid, ASPA Invalid / Unknown / Valid, IRR Mismatch / None / Match.
- 점수는 API (/api/suspects, /api/check, /api/events), mail.log, DB 에만 남는다.

## 7. 코드 위치

| 규칙 | 파일 / 함수 |
|---|---|
| default route 버림 | daemon.go `route`, replay.go `line`, hist.go `Cover` / `CoverOthers` (/0 안 봄) |
| 내부 경로 / 블랙홀 | judge.go `skipInternal`, `isBlackhole`, `Check` (블랙홀 표), blackhole.go, daemon.go `blackhole` |
| 근거와 점수 | judge.go `checkWatch`, `checkRPKI`, `checkASPA` (aspa.go), `checkIRR`, `checkHist`, 점수 상수 `score*` |
| 하이제킹 규칙 / 등급 | judge.go `hijackRule`, `ownerInPath`, `levelFor`, `levelRank` |
| 의심 건 열기 / 닫기 | event.go `Route`, `Withdraw`, daemon.go `backfillScores` (rescore) |
| 근거 짧은 표시 | web.go `reasonTag` |
