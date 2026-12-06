# 하이재킹 의심 점수표

2026-11-27 사용자 정함. 코드 = judge.go (점수 상수 / checkHist), config.go (`[judge] known` / `known_long`), 웹 표시 이름 = web.go reasonTag (아래 이름 그대로).
경로 하나의 점수 = 아래 근거 점수의 합. 근거는 중요도 순 (REG, BGP, ROV, ASPA, IRR) 으로 하나씩만 붙고, 화면 / API / 메일에도 이 순서로 보임 (11-27, DB 의 옛 이력도 화면에서는 이 순서).

**매칭 = 덮으면 됨 (Longest Match 아님, 11-27 사용자)** : REG / BGP / ROV / IRR 모두 경로 prefix 와 같거나 이를 덮는 (더 짧은) 항목을 모두 보고,
그중 하나라도 이 origin 이면 Match. ROV 만 maxLength 도 봄 (경로 길이 <= maxLength).
예) IRR 에 10.0.0.0/8 AS1234, 10.0.0.0/24 AS2345 가 있고 BGP 10.0.0.0/24 AS1234 가 오면 = IRR Match (/8 이 덮음)

## 1. 점수표

### REG (등록 = 감시 대역)
| 이름 | 뜻 | 점수 |
|---|---|---|
| REG Mismatch | 덮는 등록 대역이 있는데 그 어느 줄의 AS 도 origin / AS_PATH 에 없음 | +100 |
| REG Match | 덮는 등록 대역 중 하나의 AS 가 origin 이거나 AS_PATH 에 있음 (근거 줄 없음) | 0 |
| REG Notfound | 덮는 등록 대역 없음 = 국제 (근거 줄 없음) | 0 |
| REG White | REG Mismatch 이지만 White List (예외) 에 있음. Mismatch 와 함께 붙어 합 = 0 | -100 |

### BGP (과거 BGP 이력)
| 이름 | 뜻 | 점수 |
|---|---|---|
| BGP New Origin | 지난 30 일 덮는 prefix 에 다른 origin 이 있었고 이 origin 은 known 미만 (ROV Valid 면 BGP Unknown. ROV Notfound + IRR None 이고 다른 origin 을 지금 가진 peer 가 없어도 BGP Unknown = 이전 origin 사라짐, 11-28 사용자) | +200 |
| BGP Unknown | 덮는 prefix 에서 이 origin 을 known 미만으로만 봤거나 처음, 지난 30 일 덮는 prefix 에 다른 origin 없음 | +20 |
| BGP Known | 덮는 prefix 에 이 origin 이 known (24h) 넘게 BGP 테이블에 있었음 | -60 |

- 시간은 시 단위 (그 시간에 한 번이라도 어느 router / peer 의 경로표에 있었으면 1 시간). forget (운영 14d) 넘게 빠졌다가 다시 나오면 처음부터 다시 셈.
- 이력이 known 만큼 쌓이기 전 (설치 직후) 에는 BGP Unknown / BGP New Origin 을 붙이지 않음.

### ROV (RPKI, 해태)
| 이름 | 뜻 | 점수 |
|---|---|---|
| ROV Invalid Origin | 덮는 ROA 가 있는데 이 origin 의 것이 없음 | +80 |
| ROV Invalid Length | 이 origin 의 덮는 ROA 는 있으나 모두 maxLength 초과 | +60 |
| ROV Notfound | 덮는 ROA 없음 | 0 |
| ROV Valid | 덮는 ROA 중 하나가 이 origin 이고 경로 길이 <= maxLength | -50 |

### ASPA (해태, 12-03 사용자)
ASPA 로 AS_PATH 를 봄 (draft-ietf-sidrops-aspa-verification). AS_PATH 와 ASPA 만 보고 판단 (우리 AS 는 안 씀), 기준 = draft-ietf-sidrops-aspa-verification-32 만. 절차는 이웃 AS(N) (AS_PATH 맨 앞) 으로 고름 : 우리 Transit (`[aspa] providers`) = downstream (5.6), 아니면 (고객 / 대등 peer / RS) upstream (5.5). 5.4 계산 : upstream 은 max_up < N = Invalid, min_up < N = Unknown, downstream 은 max_up + max_down < N = Invalid, min_up + min_down < N = Unknown, 아니면 Valid.

| 이름 | 뜻 | 점수 |
|---|---|---|
| ASPA Invalid | upstream : 고객 -> 제공자 가 아닌 hop, downstream : 골짜기 (route leak), 또는 AS_PATH 에 AS_SET | 0 |
| ASPA Unknown | ASPA 가 없는 hop 때문에 정할 수 없음 | 0 |
| ASPA Valid | upstream : 모든 hop 이 ASPA 로 고객 -> 제공자 (AS 1 개 = hop 없음 = Valid), downstream : 올라가는 쪽 + 내려오는 쪽이 경로를 덮음 (AS 2 개는 5.4 계산으로 늘 Valid) | 0 |

지금은 모두 0 점 (보이기만). 하이제킹 규칙에 안 들어감. 경로 조회 (prefix + origin 만, 실제 AS_PATH 없음) 에는 안 보임.

### IRR (ROV 값과 상관없이 셈, 11-27 사용자)
| 이름 | 뜻 | 점수 |
|---|---|---|
| IRR Mismatch | 덮는 route 객체가 있는데 모두 다른 origin (11-27 : 40 -> 50) | +50 |
| IRR None | 덮는 route 객체 없음 | 0 |
| IRR Match | 덮는 route 객체 중 하나가 이 origin | -20 |

### 11-27 전 이름 (DB 의 옛 근거 글도 새 이름으로 보임)
| 전 | 지금 |
|---|---|
| 감시 대역 오류 / White List | REG Mismatch / REG White |
| BGP Known L (-100) / BGP Known S (-60), 11-27 잠깐 | BGP Known |
| BGP Seen / BGP New prefix (0) | BGP Unknown |
| BGP New origin (+40) / BGP New Origin (+100) | BGP New Origin |
| RPKI Invalid / RPKI Invalid len (+70) / RPKI NotFound | ROV Invalid Origin / ROV Invalid Length / ROV Notfound |

## 2. 등급표
| 등급 | 기준 | REG Notfound (감시 대역 밖) |
|---|---|---|
| high | **하이제킹 규칙** (아래, 점수와 상관없음) | 알람 (의심 건) |
| mid | 규칙 밖, 70 이상 (200 이상도) | 알람 아님 (열지 않음) |
| low | 0 ~ 69 | 알람 아님 (열지 않음) |
| (의심 아님) | 0 미만 | 알람 아님 (열지 않음) |

- **하이제킹 규칙** (11-27 사용자, 점수 문턱 70 -> 160 -> 200 대신) : BGP New Origin + ROV (Invalid Origin / Invalid Length / Notfound) + IRR (Mismatch / None, IRR 표 없음도 None).
  단 ROV Invalid Length 이고 경로가 IPv4 /24, IPv6 /48 보다 상세하면 하이제킹 아님 (mid). REG (감시 대역) 는 규칙에 안 들어감.
  또 덮는 이력의 다른 origin 이 이번 update 의 AS Path 에 있으면 하이제킹 아님 (11-27 사용자, 근거 BGP Owner Path 0 점, 점수는 그대로라 New Origin 조합은 mid). 정리 = [rules.md](rules.md)
- 감시 대역 밖 = high 만 알람 (11-27 사용자, 설정 `[judge] event_level = high`). mid 40 -> 70, low 1 -> 0 (11-27)
- 감시 대역 안 (REG Mismatch) = 점수와 상관없이 늘 알람. 점수는 참조값 (REG White 면 예외 표로, 메일 없음)

## 3. 조합 (REG Notfound = 감시 대역 밖, 33 개)
BGP / ROV / IRR 의 모든 조합 (REG 는 Notfound = 0 점이라 칸 없음). 순서 = BGP -> ROV -> IRR 각각 점수 높은 것부터.
BGP New Origin + ROV Valid 3 개는 나오지 않음 (Valid 면 BGP New Origin 대신 BGP Unknown = 아래 Unknown + Valid 줄).

| # | BGP | ROV | IRR | 계산 (BGP + ROV + IRR) | 점수 | 등급 |
|---|---|---|---|---|---|---|
| 1 | New Origin | Invalid Origin | Mismatch | 200 + 80 + 50 | 330 | high |
| 2 | New Origin | Invalid Origin | None | 200 + 80 + 0 | 280 | high |
| 3 | New Origin | Invalid Origin | Match | 200 + 80 - 20 | 260 | mid (IRR Match) |
| 4 | New Origin | Invalid Length | Mismatch | 200 + 60 + 50 | 310 | high (/24 · /48 보다 상세하면 mid) |
| 5 | New Origin | Invalid Length | None | 200 + 60 + 0 | 260 | high (/24 · /48 보다 상세하면 mid) |
| 6 | New Origin | Invalid Length | Match | 200 + 60 - 20 | 240 | mid (IRR Match) |
| 7 | New Origin | Notfound | Mismatch | 200 + 0 + 50 | 250 | high |
| 8 | New Origin | Notfound | None | 200 + 0 + 0 | 200 | high |
| 9 | New Origin | Notfound | Match | 200 + 0 - 20 | 180 | mid (IRR Match) |
| 10 | Unknown | Invalid Origin | Mismatch | 20 + 80 + 50 | 150 | mid |
| 11 | Unknown | Invalid Origin | None | 20 + 80 + 0 | 100 | mid |
| 12 | Unknown | Invalid Origin | Match | 20 + 80 - 20 | 80 | mid |
| 13 | Unknown | Invalid Length | Mismatch | 20 + 60 + 50 | 130 | mid |
| 14 | Unknown | Invalid Length | None | 20 + 60 + 0 | 80 | mid |
| 15 | Unknown | Invalid Length | Match | 20 + 60 - 20 | 60 | low |
| 16 | Unknown | Notfound | Mismatch | 20 + 0 + 50 | 70 | mid |
| 17 | Unknown | Notfound | None | 20 + 0 + 0 | 20 | low |
| 18 | Unknown | Notfound | Match | 20 + 0 - 20 | 0 | low |
| 19 | Unknown | Valid | Mismatch | 20 - 50 + 50 | 20 | low |
| 20 | Unknown | Valid | None | 20 - 50 + 0 | -30 | - |
| 21 | Unknown | Valid | Match | 20 - 50 - 20 | -50 | - |
| 22 | Known | Invalid Origin | Mismatch | -60 + 80 + 50 | 70 | mid |
| 23 | Known | Invalid Origin | None | -60 + 80 + 0 | 20 | low |
| 24 | Known | Invalid Origin | Match | -60 + 80 - 20 | 0 | low |
| 25 | Known | Invalid Length | Mismatch | -60 + 60 + 50 | 50 | low |
| 26 | Known | Invalid Length | None | -60 + 60 + 0 | 0 | low |
| 27 | Known | Invalid Length | Match | -60 + 60 - 20 | -20 | - |
| 28 | Known | Notfound | Mismatch | -60 + 0 + 50 | -10 | - |
| 29 | Known | Notfound | None | -60 + 0 + 0 | -60 | - |
| 30 | Known | Notfound | Match | -60 + 0 - 20 | -80 | - |
| 31 | Known | Valid | Mismatch | -60 - 50 + 50 | -60 | - |
| 32 | Known | Valid | None | -60 - 50 + 0 | -110 | - |
| 33 | Known | Valid | Match | -60 - 50 - 20 | -130 | - |
