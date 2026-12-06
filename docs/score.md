# Hijack suspicion score table

Decided 2026-11-27. Code: judge.go (score constants / checkHist), config.go (`[judge] known` / `known_long`); display names on the web UI: web.go reasonTag (the names below, verbatim).
The score of a route = the sum of the evidence scores below. Evidence is attached at most once per kind, in order of importance (REG, BGP, ROV, ASPA, IRR), and appears in this order on the screens, the API and in mail (older history rows in the DB are shown in this order too).
The original Korean text is kept as [score.ko.md](score.ko.md). The rules around the table are in [rules.md](rules.md).

**Matching = covering is enough (not Longest Match):** for REG / BGP / ROV / IRR alike, every entry with the same prefix as the route, or a shorter prefix that covers it, is looked at,
and if any of them has this origin it is a Match. Only ROV also looks at maxLength (route length <= maxLength).
Example: IRR has 10.0.0.0/8 AS1234 and 10.0.0.0/24 AS2345, and BGP 10.0.0.0/24 AS1234 arrives = IRR Match (the /8 covers it).

"Watched ranges" are the prefixes in the watch list (shown per category, "domestic" in the Korean UI); "global" is everything else (REG Notfound).

## 1. Score table

### REG (registration = watched ranges)
| Name | Meaning | Points |
|---|---|---|
| REG Mismatch | A covering registered range exists, but the AS of none of its lines is the origin or in the AS_PATH | +100 |
| REG Match | The AS of one of the covering registered ranges is the origin or is in the AS_PATH (no evidence line) | 0 |
| REG Notfound | No covering registered range = global (no evidence line) | 0 |
| REG White | It is a REG Mismatch, but is in the White List (exceptions). Attached together with Mismatch, the sum = 0 | -100 |

### BGP (BGP history)
| Name | Meaning | Points |
|---|---|---|
| BGP New Origin | In the last 30 days a covering prefix had a different origin, and this origin has been seen for less than known. (With ROV Valid it is BGP Unknown instead. It is also BGP Unknown when RPKI is Notfound + IRR None and no peer currently holds any other origin = previous origin gone, 11-28.) | +200 |
| BGP Unknown | This origin was seen on the covering prefix for less than known only, or it is the first time; no other origin on the covering prefix in the last 30 days | +20 |
| BGP Known | This origin was in the BGP table on the covering prefix for more than known (24h) | -60 |

- Time is counted in hours (an hour counts as 1 if the route was in the table of any router / peer at least once during it). If it drops out for longer than forget (14d in production) and comes back, counting starts over.
- Before the history has accumulated as much as known (right after installation), BGP Unknown / BGP New Origin are not attached.
- BGP Owner Path (0 points) is attached when it would be New Origin but another origin of the covering history is in this AS Path (see below).

### ROV (RPKI, Haetae)
| Name | Meaning | Points |
|---|---|---|
| ROV Invalid Origin | A covering ROA exists, but none for this origin | +80 |
| ROV Invalid Length | A covering ROA for this origin exists, but all have a maxLength that is exceeded | +60 |
| ROV Notfound | No covering ROA | 0 |
| ROV Valid | One of the covering ROAs is for this origin and route length <= maxLength | -50 |

### ASPA (Haetae, 12-03)
AS_PATH check with ASPA records (draft-ietf-sidrops-aspa-verification). Judged from the AS_PATH and ASPA alone (our own AS is not used), by draft-ietf-sidrops-aspa-verification-32 only. The procedure is chosen by the neighbor AS(N) (first AS of the AS_PATH): one of our transits (`[aspa] providers`) = downstream (5.6), otherwise (customer / lateral peer / RS) = upstream (5.5). Section 5.4 ramps: upstream Invalid if max_up < N, Unknown if min_up < N; downstream Invalid if max_up + max_down < N, Unknown if min_up + min_down < N; else Valid.

| Name | Meaning | Points |
|---|---|---|
| ASPA Invalid | upstream: a hop is not customer -> provider; downstream: a valley (route leak); or an AS_SET in the AS_PATH | 0 |
| ASPA Unknown | Hops without ASPA keep it from being decided | 0 |
| ASPA Valid | upstream: every hop is attested customer -> provider (1 AS = no hop = Valid); downstream: up-ramp + down-ramp cover the path (2 ASes are always Valid by the 5.4 calculation) | 0 |

All 0 for now (shown only). Not part of the hijack rule. Not shown on Route check (prefix + origin only, no real AS_PATH).

### IRR (counted regardless of the ROV value)
| Name | Meaning | Points |
|---|---|---|
| IRR Mismatch | Covering route objects exist, but all have other origins (40 -> 50 on 11-27) | +50 |
| IRR None | No covering route object | 0 |
| IRR Match | One of the covering route objects has this origin | -20 |

### Evidence text (English)
These are the texts stored with each suspect (taken from reasonen.go / judge.go), for example:

| Evidence | Text |
|---|---|
| REG Mismatch | Watch-range violation 198.18.0.0/16 (AS64500, Example) but origin AS64999 |
| REG Owner Path | Watch-range owner path 198.18.0.0/16 (AS64500, Example): another peer has the same origin via AS64500 (not a hijack) |
| ROV Invalid Origin | ROV invalid (origin mismatch): VRP ... |
| ROV Invalid Length | ROV invalid (maxLength exceeded): VRP ... |
| ROV Notfound | ROV not-found: no covering VRP |
| ASPA Valid | ASPA valid (downstream) |
| ASPA Unknown | ASPA unknown (upstream): no ASPA for AS400846 (ASes whose ASPA is missing, origin first; upstream leaves out the neighbor AS(N), which is not the customer side of any hop) |
| ASPA Invalid | ASPA invalid (downstream): AS198150's ASPA does not list AS3491 (AS198150's ASPA: AS174, AS1299), AS1299's ASPA does not list AS3491 (AS1299's ASPA: AS0) (route leak) (up to 20 providers, then "... (n total)"; upstream shows only the first hop) |
| IRR None | IRR: no covering route object |
| IRR Match | IRR: the same prefix has this origin: ... |
| IRR Mismatch | IRR: covering route objects have other origins only: ... |
| BGP New Origin | BGP history: other origins in the last 30 days: ... AS64999 is a new origin (N h since ..., under known 24 h) |
| BGP Unknown | BGP history: other origins in the last 30 days: ... AS64999 is new |
| BGP Unknown (previous origin gone) | BGP history: other origins in the last 30 days: ... All gone now = changed to AS64511 (ROV Notfound, IRR None, so not a new origin) |
| BGP Owner Path | AS Path has the covering-history origin AS64500 (not a hijack) |

### Names before 11-27 (old evidence text in the DB is shown with the new names)
| Before | Now |
|---|---|
| (Korean "watch-range error") / White List | REG Mismatch / REG White |
| BGP Known L (-100) / BGP Known S (-60), briefly on 11-27 | BGP Known |
| BGP Seen / BGP New prefix (0) | BGP Unknown |
| BGP New origin (+40) / BGP New Origin (+100) | BGP New Origin |
| RPKI Invalid / RPKI Invalid len (+70) / RPKI NotFound | ROV Invalid Origin / ROV Invalid Length / ROV Notfound |

## 2. Level table
| Level | Criterion | REG Notfound (outside the watched ranges = global) |
|---|---|---|
| high | **the hijack rule** (below), regardless of the score | alarm (a suspect is opened) |
| mid | outside the rule, 70 or more (also 200 or more) | not an alarm (not opened) |
| low | 0 ~ 69 | not an alarm (not opened) |
| (not suspect) | below 0 | not an alarm (not opened) |

- **The hijack rule** (decided 11-27, instead of a score threshold, which went 70 -> 160 -> 200): BGP New Origin + ROV (Invalid Origin / Invalid Length / Notfound) + IRR (Mismatch / None; no IRR table counts as None).
  But if RPKI is Invalid Length and the route is more specific than IPv4 /24 or IPv6 /48, it is not a hijack (mid). REG (watched ranges) is not part of the rule.
  Also, if another origin of the covering history is in the AS Path of this update, it is not a hijack (evidence BGP Owner Path, 0 points; the score is unchanged, so a New Origin combination is mid). Summary = [rules.md](rules.md).
- Outside the watched ranges only high is an alarm (setting `[judge] event_level = high`). mid threshold 40 -> 70, low 1 -> 0 (11-27).
- Inside the watched ranges (REG Mismatch) it is always an alarm, whatever the score; the score is only a reference value (with REG White it goes to the exception table, no mail).

## 3. Combinations (REG Notfound = outside the watched ranges, 33 rows)
All combinations of BGP / ROV / IRR (REG is Notfound = 0 points, so it has no column). Order = BGP -> ROV -> IRR, each from the highest score.
The 3 rows BGP New Origin + ROV Valid do not occur (with Valid it is BGP Unknown instead of BGP New Origin = see the Unknown + Valid rows below).

| # | BGP | ROV | IRR | 계산 (BGP + ROV + IRR) | 점수 | 등급 |
|---|---|---|---|---|---|---|
| 1 | New Origin | Invalid Origin | Mismatch | 200 + 80 + 50 | 330 | high |
| 2 | New Origin | Invalid Origin | None | 200 + 80 + 0 | 280 | high |
| 3 | New Origin | Invalid Origin | Match | 200 + 80 - 20 | 260 | mid (IRR Match) |
| 4 | New Origin | Invalid Length | Mismatch | 200 + 60 + 50 | 310 | high (mid if more specific than /24 or /48) |
| 5 | New Origin | Invalid Length | None | 200 + 60 + 0 | 260 | high (mid if more specific than /24 or /48) |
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
