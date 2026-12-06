# hijackwatch judgement rules (as of 2026-11-27, updated through 2026-12-02)

This document collects, in one place, the rules applied from the moment a BGP update arrives until an alert goes out as a suspected hijack.
The full score and combination tables are in [score.md](score.md), and every setting in [config.md](config.md).
The original Korean text is kept as [rules.ko.md](rules.ko.md).

Terms: "watched ranges" are the prefixes registered in the watch list (the REG ranges, shown per category, "domestic" in the Korean UI). Everything else is "global". "Owner" is the AS registered for a watched range, or, for global prefixes, the origin AS seen earlier in the BGP history.

## 1. Paths filtered out before judgement

| Path | Handling |
|---|---|
| default route (0.0.0.0/0, ::/0) | Dropped on arrival. Not judged, no suspect, not added to the BGP history or the current route table. A /0 left in an old history file is ignored by the covering-history lookup. |
| internal route (peer AS = our AS, `[local] asn`) | Only routers listed in `ibgp_routers` are looked at. Internal routes from other routers, routes with AS Path length 0, and routes whose origin is a private AS (64496 ~ 65535) are ignored. |
| blackhole community (`[local] blackhole`: e.g. 65535:666, 64500:666, or the form `*:666` = match only the value after the colon) | Not judged; open suspects with the same key are closed. |
| another peer holds the same (prefix, origin) as a blackhole (11-28) | Treated as a blackhole even without the community. When that blackhole route first arrives, open suspects with the same (prefix, origin) are closed too. |
| del (withdrawal) | Not judged; open suspects with the same key are closed. |
| another peer holds the same (prefix, origin) via the owner AS of a watched range (11-28) | Judged, but instead of REG Mismatch the result is "Watch-range owner path" (0 points, not a hijack). When that owner-path route first arrives, open suspects with the same (prefix, origin) are closed (`owner:<AS>`). When all owner-path routes are gone, Mismatch applies again from the next update on (routes already received are re-judged when that peer sends them again). Note: if an attacker puts the owner AS in the AS Path, other routes with the same (prefix, origin) are hidden as well. |

## 2. The four kinds of evidence

Judgement looks at four kinds of evidence and adds up the points. Every match is **"covering is enough"**: besides the entry with the same prefix as the route, entries for any shorter prefix that covers it are looked at too (not Longest Match).

| Evidence | Result | Points | Meaning |
|---|---|---|---|
| REG (watched ranges) | Mismatch | +100 | Inside a registered range, but neither the origin nor the AS Path contains a registered AS. |
| | Owner Path (11-28) | 0 | Would be Mismatch, but another peer currently has the same (prefix, origin) via a registered AS, so no Mismatch is attached and it is not a hijack (see the table above). |
| | White | -100 | Matches the exception list (White List); cancels the Mismatch. |
| | (Match / outside the ranges) | 0 | No evidence line. |
| BGP (history) | New Origin | +200 | A covering prefix had a different origin before, and this origin has been seen for less than known (24 hours). |
| | Unknown | +20 | Seen for less than known only, or a prefix never seen before, or a new origin with ROV Valid, or a new origin whose previous origins are all gone (ROV Notfound + IRR None, see below). |
| | Known | -60 | This origin was present on a covering prefix for more than 24 hours (within the 14-day forget period). |
| | Owner Path | 0 | New Origin, but another origin from the covering history is in this AS Path (section 3). |
| ROV (Haetae RPKI) | Invalid Origin | +80 | A covering VRP exists, but for a different origin. |
| | Invalid Length | +60 | The origin matches, but the prefix is longer than maxLength. |
| | Notfound | 0 | No covering VRP. |
| | Valid | -50 | A ROA authorizes this origin. |
| ASPA (Haetae, 12-03) | Invalid | 0 | The AS_PATH goes against an ASPA (route leak / valley), or has an AS_SET. Shown only. |
| | Unknown | 0 | Some hops have no ASPA. |
| | Valid | 0 | The AS_PATH agrees with ASPA (downstream if the neighbor is one of our transits `[aspa] providers`, otherwise upstream; draft -32). |
| IRR (5 RIRs + RADB + NTTCOM) | Mismatch | +50 | All covering route objects have other origins. |
| | None | 0 | No covering route object. |
| | Match | -20 | At least one covering route object has this origin. |

Notes on the BGP history:
- Other origins are searched for over the last `hist_days` (default 30 days; if the history is shorter, as much as has accumulated).
- The history is kept in hourly units. Until it has accumulated as much as known (24 hours), Unknown / New Origin are not produced.
- With ROV Valid the result is Unknown instead of New Origin (the ROA authorizes the origin).
- **Previous origin gone (11-28):** if RPKI is Notfound and IRR is None, and no peer currently holds any of the other origins of the covering history, the result is Unknown instead of New Origin (the prefix is considered to have changed owner). Example: 198.18.162.0/24 changed from AS64510 to AS64511. Reason text: "BGP history: other origins in the last 30 days: ... All gone now = changed to AS64511 (ROV Notfound, IRR None, so not a new origin)". While a Bongsudae snapshot is being received, the peers that currently hold a route cannot be counted completely, so this check is not made (after the snapshot ends, all open suspects are re-judged).
  If a previous origin disappears later (its last peer withdraws), within 1 minute that prefix and the open global hijacks inside it are re-judged and closed (end reason "Previous origin gone").
- **known passed (11-29):** judgement happens only on updates, so a route that was below known (New Origin) at judgement time stayed as it was when no update came. Every hour (after the history is counted) the open global hijacks are re-judged; a route that has now been present for more than known becomes BGP Known and is closed (end reason "known passed"). If an update arrives for that route and it becomes BGP Known and closes (same origin), the reason is the same. Global suspects closed by "known passed" appear in the Whitelist history on the Global tab of the history screen (not in the suspected-hijack history).
- **ROA created (12-01):** if an open suspect was ROV invalid / not-found and a re-judgement (hourly or on an update) finds ROV valid so that it is no longer suspect, the end reason is "ROA created (ROV valid)" (known passed takes precedence). If an hourly re-judgement finds the suspect gone for a reason that is neither known nor ROA creation, the end reason is "Re-judged (not suspect)" (before, all of these were recorded as "known passed").

## 3. Level = the hijack rule

**high (hijack)** is decided by a combination of evidence, not by the score. A route is high when all of the following hold:

1. BGP **New Origin**
2. ROV **Invalid Origin / Invalid Length / Notfound** (not Valid)
3. IRR **Mismatch / None** (not Match; if no IRR data has been loaded yet it counts as None)

Even if the above hold, these cases are excluded from hijack:

- **Invalid Length on a long prefix:** RPKI is Invalid Length and the route is more specific than IPv4 /24 or IPv6 /48. Such routes normally do not propagate across the Internet.
- **Route through the original owner (Owner Path):** at least one of the other origins in the covering history is in the AS Path of this update. For example, the original owner AS delegated the space to a customer AS. The evidence on screen reads "AS Path has the covering-history origin AS64500 (not a hijack)".

REG (watched ranges) is not part of this rule, so changing the exception markings does not change high.

Routes that do not meet the rule are given a level by the sum of their points.

| Level | Criterion |
|---|---|
| high | Meets the hijack rule (regardless of the score). |
| mid | Outside the rule, score 70 or more (also mid at 200 or more). |
| low | Outside the rule, score 0 ~ 69. |
| not suspect | Outside the rule, score below 0. |

## 4. Alerts (opening a suspect)

The key of a suspect is (prefix, router, peer). The screens group them by (prefix, origin).

| Path | Condition for opening a suspect | Mail |
|---|---|---|
| inside the watched ranges (REG Mismatch) | Always opened, whatever the level. | Sent. If White, it goes to the exception table and no mail is sent. |
| outside the watched ranges (global) | Level at or above `event_level` = in production, high only (the hijack rule). | Not sent. Shown in the dashboard "Global" row and in /suspects. |

When the same (prefix, origin) occurs once, is closed completely and later opens again, it gets a new episode number. The "closed hijacks" table has one row per episode.

## 5. Closing a suspect

| Reason | Text on screen |
|---|---|
| del (withdrawal) of that route | Withdrawn |
| blackhole community | Blackhole |
| a non-suspect update arrives for the same key | received from origin ASxxx |
| the origin changed (reopened with the new origin) | Origin changed |
| not suspect in the re-judgement after an upgrade / rule change | Re-judged (not suspect) |
| peer down / router disconnected | peer down / Router down |
| no longer present in a Bongsudae snapshot | Not in snapshot |
| the watch list changed | Watch list changed |

(Further reasons, shown the same way in the code: "route via ASxxx received" = another peer has an owner path, "Previous origin gone", "known passed", "ROA created (ROV valid)", "Lost while recording".)

## 6. What the screens show

- The web UI shows no scores: the score columns, sorting by score, the per-evidence points and total in the expanded evidence, and the big score in the route check were all removed.
- The level colors (high red, mid yellow), the evidence text and the short tags are unchanged.
- The "Victim AS" column of the global screens (the two tables of /suspects, /invalid) = the other origin of the covering history behind the New Origin evidence (taken as the original owner). "-" if the evidence is not New Origin.
- Short tags: REG Mismatch / REG White, BGP New Origin / BGP Unknown / BGP Known / BGP Owner Path, ROV Invalid Origin / Invalid Length / Notfound / Valid, ASPA Invalid / Unknown / Valid, IRR Mismatch / None / Match.
- Scores are kept only in the API (/api/suspects, /api/check, /api/events), mail.log and the DB.

## 7. Where in the code

| Rule | File / function |
|---|---|
| dropping default routes | daemon.go `route`, replay.go `line`, hist.go `Cover` / `CoverOthers` (/0 ignored) |
| internal routes / blackhole | judge.go `skipInternal`, `isBlackhole`, `Check` (blackhole table), blackhole.go, daemon.go `blackhole` |
| evidence and scores | judge.go `checkWatch`, `checkRPKI`, `checkASPA` (aspa.go), `checkIRR`, `checkHist`, score constants `score*` |
| hijack rule / level | judge.go `hijackRule`, `ownerInPath`, `levelFor`, `levelRank` |
| opening / closing suspects | event.go `Route`, `Withdraw`, daemon.go `backfillScores` (rescore) |
| short evidence tags | web.go `reasonTag` |
