# TODO

Planned work, roughly in order of importance. Nothing here is scheduled.

## Inputs

- `-replay` : accept plain TSV lines or MRT, not only the Bongsudae
  `kafka_dump` records.

## Move site-specific features to contrib

These fit the author's network and should become optional, outside the core:

- Integration with the author's older monitoring system "nms" :
  `-import-incidents` (incident import), `-compare` (comparison with the old
  monitor).
- `-kr-watch` / `-kr-move` (KISA allocation list for Korea, fixed category 7) :
  turn into a generic "allocation list -> watch lines" tool with a
  configurable category.
- The "domestic / global" (국내 / 국제) naming : make it "watched ranges /
  everything else" with configurable labels.

## Language and time zone

- Done (12-02) : flag help, log messages, errors, alert / daily-summary mail,
  mail to other ASes, alarm text and stored evidence texts are English.
  `[http] lang = auto | en | ko` picks the UI language (`auto` = browser).
  Stored evidence texts of cases before 12-02 stay Korean in the database and
  are translated on the English screen.
- Still open : the speech voice (`ko-KR`) should follow the language setting;
  make the alert mail a template (wording, language per category).
- Times on the web pages and in mail have no zone label. Add
  `[http] timezone` or show the zone. Document that `summary_hour` is local
  time.
- Mitigation example : Korean, IOS-XR only, IPv4 only. Add English, other
  router families and IPv6.

## Security

- `/check` for guests lists watched-range events of every category. Show only
  what the guest view allows.
- Login : passkeys (WebAuthn) as an alternative to TOTP; per-session logout
  (today logout ends every session of the account).
- The AS mail form accepts any recipient, subject and body and has no limits.
  Limit recipients per AS and per request, prefer looked-up contacts, add a
  rate limit.
- `/prefix` for guests shows the mitigation template (router configuration),
  sent mail and Whitelist details, and triggers outbound contact lookups. Hide
  them for guests.
- `/timeline` : every distinct `end` value misses the cache and runs a large
  query while holding the cache lock, which also blocks the dashboard. Snap
  `end` to a grid, cap cache keys, do not block the dashboard.
- AS path graph : cap the tokens per path and the nodes / edges (paths come
  from the Internet).
- `/`, `/watch`, `/suspects` scan all open events under the main lock.
  Index by category or take a snapshot.
- Optional TLS for the MySQL connection; recommend https for the RPKI URL.
- Replace the free-text `?msg=` banner with message codes.
- Do not show raw DB / fetch errors (internal addresses) to guests.
- Handover state file : cap the small-map counts, check the free-list ids.
- Whitelist form : check the category against the configured ones, limit the
  name length.

## Documentation and packaging

Done : English install guide ([docs/install.md](docs/install.md)),
configuration reference ([docs/config.md](docs/config.md)), input formats
([docs/inputs.md](docs/inputs.md)), English rules and score tables, a fully
commented example configuration and watch list, [CHANGELOG.md](CHANGELOG.md).

Open :

- `-t` should also fail on missing keys that the daemon needs in practice
  (`[local] asn`, `[watch] file`, `[rpki] url`, `[irr]`) and list unknown keys
  at the end; today an unknown key is only a log line.
- A small demo data set (documentation prefixes, a recorded stream, an RPKI
  file) for `tools/fakestream` and `-replay`, so that the program can be tried
  without Bongsudae and Haetae.
- Source code comments are Korean; translate them (at least the file headers).
- `SECURITY.md` (how to report a
  vulnerability).
