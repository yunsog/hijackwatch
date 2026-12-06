# Configuration reference

File : `/etc/hijackwatch/hijackwatch.conf` (option `-c`). A commented example
with every key is [deploy/hijackwatch.conf](../deploy/hijackwatch.conf); the
install steps are in [install.md](install.md).

- `# ...` is a comment. `[section]` then `key = value`. A value ending with a
  comma continues on the next line (used for the IRR addresses).
- The same key twice, or a bad value, stops the start (message with file and
  line). An unknown key is logged (`unknown key ... (skipped)`) and skipped.
- Check without starting : `hijackwatch -c <file> -t` (also reads the watch list).
- The file is read at start. Most keys need a restart (or a zero-downtime
  upgrade, [install.md](install.md) section 10). The watch-list file is re-read
  within a minute.
- Durations : `30m`, `12h`, `7d`. Lists : separated by commas.

## [local]

| Key | Default | Meaning |
|---|---|---|
| `asn` | none | Your AS number (plain `64500` or `AS64500`). A route whose peer AS is this is an **internal route**. |
| `ibgp_routers` | none | Router addresses whose internal routes are judged. Internal routes from other routers, routes with an empty AS_PATH and routes whose origin is a private / reserved AS (64496 ~ 65535) are not judged. |
| `blackhole` | none | Communities that mark a blackhole route : not judged, and the open case is closed. `65535:666` is exact; `*:666` means any AS with the value 666 (the value is 0 ~ 65535). A route that no community marks is also treated as a blackhole when another peer holds the same (prefix, origin) as a blackhole. |

## [watch]

| Key | Default | Meaning |
|---|---|---|
| `file` | none | Watch list, see [deploy/watch.example.tsv](../deploy/watch.example.tsv). TAB separated `kind prefix AS category [description]`; `kind` = `reg` (registered range) or `white` (exception). For a prefix, all `reg` lines that cover it are compared and **any one** matching AS is enough. A wrong line rejects the whole file (the previous list stays in use). With `[db]` the file only seeds the empty `watch_list` table; the database is the master afterwards. |

## [rpki]

| Key | Default | Meaning |
|---|---|---|
| `url` | none | Haetae `/json-delta` address. A full copy at start, then changes (`?session=&serial=`). |
| `interval` | `10m` | How often to ask for changes (minimum `1m`). |

Safety : a change that removes more than 10 000 entries and more than 30 % of
the table, or a full copy 30 % smaller than the current table, is not applied.
See [inputs.md](inputs.md).

## [aspa]

| Key | Default | Meaning |
|---|---|---|
| `providers` | the providers that `[local] asn` registered in ASPA | Your transit (provider) ASes. If the first AS of an AS_PATH is one of them the path is verified as *downstream*, otherwise as *upstream* (draft-ietf-sidrops-aspa-verification-32). The result is shown only; it does not change the score. |

## [irr]

| Key | Default | Meaning |
|---|---|---|
| `dir` | none | Folder for the downloaded dumps (`<dir>/<source>/<file>`). |
| `source.<NAME>` | none | `auth` or `nonauth`, then one or more `https://`, `http://` or `ftp://` addresses of `.gz` RPSL dumps. `auth` = an RIR database (only the address holder registers), `nonauth` = anyone can register (RADB family). The order written is the priority. At most 255 sources. |
| `interval` | `1h` | Download every dump again and reload everything (minimum `1h`). A file that fails to download is read from the previous copy; a reload whose route count falls below half of the previous one is not applied. |

`hijackwatch -irr-fetch` downloads all dumps once and exits (for a first run or cron).
Only `route` and `route6` objects are used (RFC 2622 RPSL, parsed by hijackwatch itself).

## [feed]

| Key | Default | Meaning |
|---|---|---|
| `addr` | none (required) | Bongsudae line stream `host:port`. |
| `views` | all | BMP views to receive : `in-pre`, `in-post`, `out-pre`, `out-post`, `loc-rib`, or `all`. Sent to the collector as the first line. |

## [state]

| Key | Default | Meaning |
|---|---|---|
| `dir` | none (required) | Where open cases, history, the RPKI copy, mail log and the login key are kept (see [install.md](install.md) section 11). Created with mode 0750. |

## [http]

| Key | Default | Meaning |
|---|---|---|
| `listen` | off | Address of the web UI and JSON API, e.g. `127.0.0.1:5004`. Empty = off. |
| `allow` | `127.0.0.1, ::1` | Addresses / ranges that may connect; others get 403. This is the only protection when `[auth]` is off. |
| `trusted_proxies` | none | Reverse-proxy addresses. Only a request from one of them may set `X-Forwarded-For`, which then names the user in the audit log and login lockouts. Restart to change. |
| `origins` | none | Host names of the site in front. A POST with an `Origin` / `Referer` from there is accepted (other sites get 403). |
| `lang` | `auto` | UI language `auto` (browser) / `ko` / `en`. `?lang=` and the `lang` cookie win. |
| `category.<n>` | `Category <n>` | Name of watch-list category `n`. |
| `category_en.<n>` | the `category.<n>` name | Name on the English screen. |
| `mitigation_dir` | none | Folder with `category<n>.tmpl`, the emergency-action text (router configuration) of category `n`, shown on a case page. A Go `text/template`; see [deploy/mitigation.example.tmpl](../deploy/mitigation.example.tmpl). |
| `alarm_categories` | none | Categories (numbers and `world`) whose alarms make the dashboard play a sound. `world` = prefixes outside the watch list. |
| `alarm_sound` | browser voice | mp3 file played instead. |
| `alarm_text` | `BGP hijack detected` | Text the browser reads three times. |

## [dashboard]

One card (an iframe, e.g. a Grafana / Kibana panel) per key, shown in file order.

| Key | Default | Meaning |
|---|---|---|
| `embed.<key>.url` | none (required) | Address of the iframe. |
| `embed.<key>.title`, `title_en` | the key | Card title (English screen). |
| `embed.<key>.link` | none | Address of the "new window" button. |
| `embed.<key>.height` | `180` | Visible height in px (50 ~ 2000). |
| `embed.<key>.cut` | `0` | Pixels hidden at the top of the iframe (0 ~ 400). |
| `embed.<key>.role` | `viewer` | Shown to this role and above. |

## [auth]

No `[auth]` section, or `enable = false` : **no login**; everyone allowed by
`[http] allow` is an Admin. `enable = true` needs `[db]`.

| Key | Default | Meaning |
|---|---|---|
| `enable` | `false` | Use accounts (table `account` in the database). |
| `guest` | none | Categories (numbers and `world`) a visitor who is not logged in can see, read-only. None = the login page only. |
| `group.<key>` | none | Operator group : `Name : 1, 2, world` = the categories its members see and may change (the order is their menu order). `<key>` = lowercase letters, digits, `-`. Adding a group needs a restart. |
| `session` | `12h` | Server-side login lifetime (1h ~ 30d). |
| `cookie_secure` | `false` | Send the cookie over https only. Set `true` when users come through https (then a plain-http visit cannot log in). |
| `notice.<n>` | none | Warning text under the login box, one line per number. |

Accounts : people (password + TOTP), groups (shared, password only) and tokens
(`Authorization: Bearer hwt_...`). Passwords are PBKDF2-SHA256 (600 000
rounds), at least 8 characters; 5 wrong tries lock an account for 15 minutes,
20 wrong tries from one address in 10 minutes lock that address for 10 minutes.
Create the first Admin with `-useradd` ([install.md](install.md) section 8).

**Behind a login proxy** (nginx etc.) : create a token account (for example
Operator of one group), let the proxy send `Authorization: Bearer <token>` after
its own login succeeds and `Authorization: ""` when it fails (the visitor is then
a Guest). Do not let the proxy drop the `hw_s` / `hw_p` cookies, or the
hijackwatch login cannot be used.

## [judge]

| Key | Default | Meaning |
|---|---|---|
| `event_level` | `mid` | A route **outside** the watch list opens a case at this level or higher : `high`, `mid`, `low`. Watch-list violations always open a case. |
| `known` | `24h` | A (prefix, origin) that stayed in the BGP table longer than this is "BGP Known" (-60 points). `0` = off. |
| `forget` | `30d` | A route gone longer than this is counted as new when it comes back. |
| `hist_days` | `30` | How far back to look for other origins of the same prefix ("new origin" evidence). 0 ~ 365, `0` = off. |
| `well_known` | none | `origin:victim` AS pairs (comma separated) of known hijacks : listed in their own table and not counted on the dashboard. |

The score table is [score.md](score.md); the rules are in [rules.md](rules.md).

## [db]

| Key | Default | Meaning |
|---|---|---|
| `host` | none | `host` or `host:port` (3306). Empty = no database (history only in `events.log`; no login, no list editing, no incident pages). |
| `name` | `hijackwatch` | Database name (create it first). |
| `user` | `hijackwatch` | |
| `password_file` | none | First line = the password. Mode 600 or 640; refused if group-writable or readable by others. |
| `keep` | `90d` | How long closed cases outside the watch list are kept (at least `1d`). |

## [mail]

`enable = false` (default) sends nothing and writes the mail to
`<state dir>/mail.log` instead.

| Key | Default | Meaning |
|---|---|---|
| `enable` | `false` | Send mail. |
| `server`, `port` | `smtp.example.com`, `465` | SMTP server. Port 465 = TLS from the start, any other port = STARTTLS (required). |
| `user`, `password_file` | none | SMTP account; the file has the password on the first line (mode 600 or 640). |
| `from_name` | `hijackwatch` | Sender name. |
| `subject` | `BGP hijack alarm` | Subject. |
| `interval` | `4h` | The same open case is mailed again after this long (minimum `1m`). |
| `to.<n>` | none | Recipients of the alert mail of category `n` (every minute the new / due cases of a category go out in one mail). |
| `company.<n>` | `company.0` | Signature of mail sent to other ASes about a prefix of category `n`. |
| `summary_to` | none | Recipients of the daily summary (new high cases outside the watch list in the last 24 h). Empty = off. |
| `summary_hour` | `9` | Hour of the summary, **server local time** (0 ~ 23). |

Mail is collected only while the stream is connected and the snapshot has
ended. Test with `-mail-test <address>` before `enable = true`.

## [asn]

| Key | Default | Meaning |
|---|---|---|
| `url` | `https://ftp.ripe.net/ripe/asnames/asn.txt` | AS names shown on the screens (downloaded once a day). |

## Command line

`hijackwatch -h` lists every option. The ones for operators :

| Option | Meaning |
|---|---|
| (none) | Run as the service. SIGTERM / Ctrl-C saves the open cases and exits. SIGUSR2 = zero-downtime upgrade, SIGHUP (`systemctl reload`) = the same hand-over to re-read the configuration ([install.md](install.md) section 10). |
| `-c <file>` | Configuration (default `/etc/hijackwatch/hijackwatch.conf`). |
| `-t` | Check the configuration and the watch list, then exit. |
| `-irr-fetch` | Download all IRR dumps, then exit. |
| `-useradd <ID> -role admin\|operator\|viewer [-group <key>] [-name <name>] [-token]` | Create an account in the database, print the temporary password / token once, exit. |
| `-mail-test <address>` | Send one test mail with `[mail]`, ignoring `enable`. |
| `-replay <dump> [-rpki-file <f>] [-o <f>]` | Judge a recorded Bongsudae `kafka_dump` file offline. |
| `-rov` | Read `prefix AS` lines from stdin and print the RPKI state of each (to compare with Haetae). |
| `-version` | Print the version and exit. |

Site-specific tools (`-kr-watch`, `-kr-move`, `-import-watch`, `-undo`,
`-import-incidents`, `-compare`) are described in `hijackwatch -h`; they fit
the author's network and are planned to move out of the core ([TODO.md](../TODO.md)).
