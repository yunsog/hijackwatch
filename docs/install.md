# Installing hijackwatch

This page takes you from a clone of the repository to a running service. All
addresses are documentation values; replace them with yours. Every
configuration key is explained in [config.md](config.md).

## 1. What you need

| | Required | Notes |
|---|---|---|
| BGP input | **Bongsudae** BMP collector | hijackwatch connects to its line stream (`[feed] addr`). The stream format is in [inputs.md](inputs.md), so another program that speaks it can be used instead. |
| RPKI input | **Haetae** relying party | hijackwatch calls its `/json-delta` API (`[rpki] url`). Without an RPKI table hijackwatch does not start reading BGP. |
| Build | Go 1.26 or later | The binary is static (`CGO_ENABLED=0`). The MySQL driver is vendored, so no download is needed to build. |
| Server | Linux with systemd | Memory grows with the routing table you feed it. The author's instance, which receives full tables, uses about 2 GB (RPKI about 90 MB, IRR about 450 MB, and twice the IRR while it reloads). The unit file caps it at 4 GB (`MemoryMax`); lower it for a small network. |
| Network | outgoing HTTPS / FTP | to download the IRR dumps (RIPE, APNIC, ARIN, AFRINIC, LACNIC, RADB, NTTCOM). |
| Database | MySQL / MariaDB (recommended) | Without it the live screens and the JSON API work, but history, timeline, watch-list editing, accounts (login) and incident pages are empty. |
| Mail | an SMTP account (optional) | Off until `[mail] enable = true`. |

Where your routers' BMP goes : routers -> Bongsudae -> (line stream) -> hijackwatch.
Set up Bongsudae and Haetae first and check that their ports answer from the
hijackwatch server (`nc -vz 192.0.2.20 5003`, `curl -s http://192.0.2.10:5002/json-delta | head -c 200`).

## 2. Build and test

```
git clone https://github.com/yunsog/hijackwatch.git
cd hijackwatch
CGO_ENABLED=0 go build -o hijackwatch .
go test ./...
./hijackwatch -version
```

## 3. Install the files

```
# a dedicated account (the service never runs as root)
sudo useradd --system --home-dir /var/lib/hijackwatch --shell /usr/sbin/nologin hijackwatch

sudo install -m 755 hijackwatch /usr/local/bin/hijackwatch
sudo install -d -m 755 /etc/hijackwatch
sudo install -m 644 deploy/hijackwatch.conf /etc/hijackwatch/hijackwatch.conf
sudo install -m 644 deploy/watch.example.tsv /etc/hijackwatch/watch.tsv
sudo install -d -m 755 -o hijackwatch -g hijackwatch /var/lib/hijackwatch
```

## 4. Configure

Edit `/etc/hijackwatch/hijackwatch.conf`. The minimum :

| Key | Put |
|---|---|
| `[local] asn` | your AS number |
| `[local] ibgp_routers` | your routers whose internal (iBGP) routes should be judged |
| `[rpki] url` | the Haetae `/json-delta` address |
| `[feed] addr` | the Bongsudae line-stream `host:port` |
| `[watch] file` | the watch list (below) |

Keep the IRR sources as they are. The other keys have defaults; see
[config.md](config.md).

**The watch list** is your own and your customers' prefixes with the AS that
may announce each one (`reg`), and exceptions (`white`). Replace the example
lines in `/etc/hijackwatch/watch.tsv`; the format is explained at the top of
[deploy/watch.example.tsv](../deploy/watch.example.tsv). Fields are separated
by a **TAB**. Routes outside the list are still judged (RPKI, IRR, BGP history)
and shown as "global" cases, so an empty or small list is fine to start.

Check both files :

```
sudo -u hijackwatch /usr/local/bin/hijackwatch -c /etc/hijackwatch/hijackwatch.conf -t
# config /etc/hijackwatch/hijackwatch.conf, watch list (...) reg 5 / white 1, IRR sources 7
```

`-t` stops on a wrong value or a wrong watch-list line (with the file and line
number). An unknown key is only logged as `unknown key ... (skipped)`, so read
the log of the first start for typos.

## 5. Download the IRR dumps

```
sudo -u hijackwatch /usr/local/bin/hijackwatch -c /etc/hijackwatch/hijackwatch.conf -irr-fetch
```

This takes a few minutes and about 100 MB of disk (compressed dumps) under `[irr] dir`. If you skip
it, the daemon downloads the dumps itself when it finds none. After that it
reloads them every `[irr] interval`.

## 6. Start the service

```
sudo install -m 644 deploy/hijackwatch.service /etc/systemd/system/hijackwatch.service
sudo systemctl daemon-reload
sudo systemctl enable --now hijackwatch
```

Check :

```
journalctl -u hijackwatch -f            # start, RPKI loaded, IRR loaded, "snapshot end", then one status line per minute
curl -s 127.0.0.1:5004/api/status       # counters (JSON)
```

Bongsudae first sends a **snapshot** of its whole routing table; with a large
table this takes a while (about 40 minutes on the author's network, which has many peers with
full tables; a small network takes seconds). Until `snapshot end` appears in the log, open cases are not final and
no mail is sent. After a restart the snapshot comes again, which is why
upgrades use the zero-downtime way (section 10).

Open `http://127.0.0.1:5004/` (or the address you set in `[http] listen`; the
caller must be inside `[http] allow`).

> **Security** : with no `[auth]` section there is **no login** and everyone in
> `[http] allow` is an Admin who can edit the lists and send mail. Keep
> `listen` on 127.0.0.1, or turn on login (section 8) before opening it to
> other hosts. Put a reverse proxy with TLS in front if the UI leaves the host
> (`[http] trusted_proxies`, `[auth] cookie_secure = true`).

## 7. Database (recommended)

Create the database and a user that can use only it (MySQL 8 / MariaDB 10.5+) :

```sql
CREATE DATABASE hijackwatch CHARACTER SET utf8mb4;
CREATE USER 'hijackwatch'@'192.0.2.%' IDENTIFIED BY 'a-long-random-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON hijackwatch.* TO 'hijackwatch'@'192.0.2.%';
```

Put the password on the first line of a file only the service can read, and
enable the keys in `[db]` :

```
echo 'a-long-random-password' | sudo tee /etc/hijackwatch/db.pass >/dev/null
sudo chown hijackwatch:hijackwatch /etc/hijackwatch/db.pass && sudo chmod 600 /etc/hijackwatch/db.pass
# [db] host = 192.0.2.40   (name / user default to hijackwatch)  password_file = /etc/hijackwatch/db.pass
sudo systemctl restart hijackwatch
```

The tables (`event`, `watch_list`, `watch_log`, `notify_log`, `incident`,
`account`) are created at start, and missing columns are added when a new
version needs them. A password file that other users can read, or the group
can write, is refused. If the database cannot be reached at start, hijackwatch
runs without it and tries again every minute (`/api/status` shows
`db_start_err`).

Once the database is in use it is the **master of the watch list** : the file
only seeds the empty `watch_list` table the first time, later changes are made
on the web UI (Admin / Operator), and the file is not read again. A copy in
the shape of the file is written to `<state dir>/watch_db.tsv`.

Closed cases outside the watch list are removed after `[db] keep` (90 days);
watch-list cases are kept.

## 8. Login (accounts)

Needs `[db]`. Add to the configuration :

```
[auth]
enable = true
```

then restart, and create the first Admin on the server :

```
sudo -u hijackwatch /usr/local/bin/hijackwatch -c /etc/hijackwatch/hijackwatch.conf -useradd admin -role admin -name "Administrator"
# prints a temporary password once
```

Open the UI, log in, set a new password and register an authenticator app
(TOTP). More accounts are made on the "Accounts" page. Roles :

| Role | Sees | Can change | Settings / accounts |
|---|---|---|---|
| Guest (not logged in) | only `[auth] guest` categories (none = the login page) | no | no |
| Viewer | everything (or one group) | no | no |
| Operator | the categories of its `[auth] group.<key>` | those categories | no |
| Admin | everything | everything | yes |

Scripts can use a token account : `-useradd ci -role viewer -token` prints a
token once; send it as `Authorization: Bearer <token>`.

If you lose every Admin, create a new one with `-useradd` again. Behind a
reverse proxy that does its own login, create a token account for it and let
the proxy add the `Authorization` header; see [config.md](config.md) `[auth]`.

## 9. Mail (optional)

Fill `[mail]` (server, port, user, password file, `to.<category>`), then test
**before** turning it on; the test mail is sent even while `enable = false` :

```
sudo -u hijackwatch /usr/local/bin/hijackwatch -c /etc/hijackwatch/hijackwatch.conf -mail-test you@example.com
```

With `enable = false` nothing is sent and the mail that would have been sent is
written to `/var/lib/hijackwatch/mail.log`, so you can look at it first. Set
`enable = true` and restart to send.

## 10. Upgrading

[tools/upgrade.sh](../tools/upgrade.sh) tests, builds, installs the new binary
and sends `SIGUSR2`. The running process hands its stream connection and HTTP
socket to the new binary with the same pid, so there is no new snapshot and
the page does not go down. It needs `sudo` and a clone of the repository.

After changing only the configuration, run `sudo systemctl reload hijackwatch`
(`SIGHUP`, needs `ExecReload=/bin/kill -HUP $MAINPID` in the unit file, see
[deploy/hijackwatch.service](../deploy/hijackwatch.service)). It does the same
hand-over, so the new process reads the configuration from scratch without a
new snapshot. If the new configuration is invalid, the hand-over is aborted
and the old process keeps running with the old configuration.

```
git pull && tools/upgrade.sh          # -n skips the tests
```

A plain `sudo systemctl restart hijackwatch` also works but makes Bongsudae
send the snapshot again. Use it when the unit file changed. Changes to the
configuration are read by the new process, so `upgrade.sh` also applies them
(install the new files first). The watch-list file is re-read within a minute
without any restart.

## 11. Files and logs

| Path | What |
|---|---|
| `/etc/hijackwatch/hijackwatch.conf`, `watch.tsv`, `db.pass`, `mail.pass` | configuration |
| `/var/lib/hijackwatch/events.json` | open cases (saved every 5 minutes and at exit) |
| `/var/lib/hijackwatch/events.log` | case history (rotated at 200 MB) |
| `/var/lib/hijackwatch/rpki.json` | last full copy from Haetae (used if Haetae is down at start) |
| `/var/lib/hijackwatch/irr/` | downloaded IRR dumps |
| `/var/lib/hijackwatch/mail.log`, `notify.log` | mail written / sent |
| `/var/lib/hijackwatch/session.key` | login cookie key (created at first start, mode 0600) |
| `journalctl -u hijackwatch` | program log |

## 12. Trying it without Bongsudae

[tools/fakestream](../tools/fakestream) pretends to be Bongsudae and replays a
recorded `kafka_dump` file (a Bongsudae dump of the `unicast_prefix` topic) :

```
go run ./tools/fakestream -dump my.dump.gz -listen 127.0.0.1:5003 -snap 100000
```

and `-replay` judges such a file and prints the suspects (`-rpki-file` takes a
saved Haetae `/json-delta`) :

```
./hijackwatch -c hijackwatch.conf -replay my.dump.gz -rpki-file rpki.json -o suspects.tsv
```

## 13. Troubleshooting

| Symptom | Look at |
|---|---|
| Does not start : `daemon mode needs config [feed] addr and [state] dir` | those two keys are missing |
| Starts, but no cases and `snapshot end` never appears | `[feed] addr` unreachable, or `[feed] views` names a view the collector does not send; see the `feed` lines in the log and `/api/status` |
| No RPKI judgement | `[rpki] url` unreachable (the log says so); a saved `rpki.json` is used until it is |
| Web page : 403 | the caller is not inside `[http] allow` |
| Web page : "DB not connected" on login | `[db]` is wrong or unreachable; accounts need it |
| `password file ... mode ... (must be 600 or 640)` | `chmod 600` the file and `chown hijackwatch` it |
| `unknown key ... (skipped)` in the log | typo in the key name, or a key of another version |
