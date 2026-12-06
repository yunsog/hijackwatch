<p align="center"><img src="docs/logo/hijackwatch_logo.png" alt="hijackwatch" width="320"></p>

# hijackwatch

hijackwatch watches the BGP routes your routers receive and tells you when a
route looks like a hijack. It does not say "this is a hijack". It gives each
suspicious route a level and the evidence behind it. It only alerts; it never
blocks a route or changes router configuration.

For every BGP update it combines four sources of evidence:

- **REG (watched ranges)** : your own and your customers' prefixes with the
  ASes allowed to announce them, plus a Whitelist of known exceptions.
- **RPKI** : route origin validation (RFC 6811) against the VRPs of an RPKI
  relying party, and ASPA verification of the AS_PATH (shown, not scored).
- **IRR** : route / route6 objects from RPSL dumps (RFC 2622) of the five RIRs,
  RADB and NTTCOM, fetched and parsed by hijackwatch itself.
- **BGP history** : how long each (prefix, origin) has been in the table and
  which other origins announced the prefix before ("new origin").

The rules are in [docs/rules.md](docs/rules.md) and the score table in
[docs/score.md](docs/score.md). The original Korean texts are kept as
[rules.ko.md](docs/rules.ko.md) and [score.ko.md](docs/score.ko.md).

## Status

hijackwatch runs in the author's operations network. It is new software and
is tied to two companion projects by the same author:

- **BGP input** : the line stream of the Bongsudae BMP collector (snapshot of
  the current routing table, then live updates). No other BGP input is
  planned.
- **RPKI input** : the `/json-delta` API of the Haetae relying party
  ([github.com/yunsog/haetae](https://github.com/yunsog/haetae)). No other RPKI
  input is planned.

What you need :

- **Required** : Haetae (RPKI) and Bongsudae (BGP). The formats hijackwatch
  reads from them are in [docs/inputs.md](docs/inputs.md).
- **Recommended** : MySQL / MariaDB. Without it the live screens and the JSON
  API work, but the history, timeline, Whitelist / watch-list editing, login
  and incident pages are empty. Mail : alerts, the daily summary and mail to
  the involved ASes only work when `[mail]` is configured.
- **Optional** : a web proxy in front of the web UI.

## How it was built

hijackwatch is a personal project, built by one person in their own time.
The code was written with an LLM coding agent, used heavily throughout. The
author directed the work and made the design decisions.

hijackwatch is an independent implementation, written from the RFCs. The
source code of other hijack detection systems (BGPalerter, ARTEMIS, IRRd and
others) was not consulted; IRRd is used only to compare output.

Introduction slides (7 pages) : [English](docs/hijackwatch_en.pdf),
[Korean](docs/hijackwatch_ko.pdf).

## Features

- **Detection** : per-update judgement with a level (high = hijack rule, mid,
  low) and the evidence, for watched ranges and for all other prefixes
  ("global"). Blackhole communities, routes via the legitimate owner and
  origin changes after the old origin withdrew are handled.
- **Web UI** : dashboard per category with alarm sound, open suspects, closed
  history, timelines, AS path graphs, route check, watch-list and Whitelist
  editing, mitigation templates, mail to the involved ASes. Korean and
  English (`[http] lang`), optional login with roles (Guest / Viewer /
  Operator / Admin), password + TOTP or Bearer tokens.
- **JSON API** : status, suspects, events, route check.
- **Mail** : alerts per category and a daily summary (off until configured).
- **Operations** : state kept across restarts, zero-downtime upgrade on
  `SIGUSR2` (the running process hands its stream connection and HTTP socket
  to the new binary, same pid), size / time limits on every untrusted input,
  hardened systemd unit.

## Build

Go 1.26 or later.

```
go install github.com/yunsog/hijackwatch@latest
```

or from a clone :

```
git clone https://github.com/yunsog/hijackwatch.git
cd hijackwatch
CGO_ENABLED=0 go build -o hijackwatch .
go test ./...
```

## Quick start

The full guide is [docs/install.md](docs/install.md) (dedicated account,
database, login, mail, upgrades, troubleshooting) and every configuration key
is in [docs/config.md](docs/config.md). In short :

```
sudo useradd --system --home-dir /var/lib/hijackwatch --shell /usr/sbin/nologin hijackwatch
sudo install -m 755 hijackwatch /usr/local/bin/hijackwatch
sudo install -d -m 755 /etc/hijackwatch
sudo install -m 644 deploy/hijackwatch.conf /etc/hijackwatch/hijackwatch.conf     # edit : your AS, Haetae, Bongsudae
sudo install -m 644 deploy/watch.example.tsv /etc/hijackwatch/watch.tsv           # edit : your prefixes (TAB separated)
sudo install -d -m 755 -o hijackwatch -g hijackwatch /var/lib/hijackwatch

# check the configuration and the watch list, then exit
sudo -u hijackwatch hijackwatch -c /etc/hijackwatch/hijackwatch.conf -t
# fetch the IRR dumps once (the daemon then reloads them every [irr] interval)
sudo -u hijackwatch hijackwatch -c /etc/hijackwatch/hijackwatch.conf -irr-fetch

# run as a service
sudo install -m 644 deploy/hijackwatch.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now hijackwatch
curl -s 127.0.0.1:5004/api/status
```

Then open `http://127.0.0.1:5004/`. **Without an `[auth]` section there is no
login** and everyone in `[http] allow` is an Admin : keep it on 127.0.0.1 or
turn on login first (install.md section 8).

Files : [deploy/hijackwatch.conf](deploy/hijackwatch.conf) (example
configuration), [deploy/watch.example.tsv](deploy/watch.example.tsv) (watch
list), [deploy/hijackwatch.service](deploy/hijackwatch.service) (systemd unit),
[deploy/mitigation.example.tmpl](deploy/mitigation.example.tmpl) (emergency
action template), [tools/upgrade.sh](tools/upgrade.sh) (zero-downtime
upgrade), `tools/fakestream` (replays a recorded stream for testing).

The example files use documentation addresses only. The configuration
comments, the web UI texts and the screens are in English and Korean; the
source code comments are in Korean.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
