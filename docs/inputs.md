# Input formats

hijackwatch reads two inputs, both from companion projects by the same author:

- BGP routes : the **line stream** of the Bongsudae BMP collector (TCP).
- RPKI : the **`/json-delta`** HTTP API of the Haetae relying party.

This page describes what hijackwatch expects from each. The authoritative
descriptions are in the Bongsudae and Haetae documentation.

## 1. Bongsudae line stream

Config : `[feed] addr = host:port`, optional `[feed] views = in-pre,loc-rib`.

### Connection

1. hijackwatch connects over TCP. If `views` is set it sends one line first:
   `views=in-pre,loc-rib\n`. Names: `in-pre`, `in-post`, `out-pre`,
   `out-post`, `loc-rib`. No `views` line (or `views=all`) = all views.
2. Bongsudae sends a **snapshot** of its current routing table, then **live**
   updates, one text line each, `\n` terminated.
3. When the connection drops, or no line arrives for 90 seconds, hijackwatch
   reconnects (5 s, doubling up to 60 s). The new connection starts with a
   full snapshot again, so no offsets are needed.

### Lines

A line is either a data line or a control line.

Data line : `<topic>\t<TSV row>` with the topic one of

| topic | row |
|---|---|
| `openbmp.parsed.unicast_prefix` | one IPv4 / IPv6 unicast route, add or withdraw |
| `openbmp.parsed.peer` | peer up / down |
| `openbmp.parsed.router` | router init / term (BMP session start / end) |

The row is the OpenBMP message-bus v1.7 TSV: fields are separated by a tab,
the first field is the action. Other topics are counted as bad lines.

Control line : `stream\t<kind>\t...`

| kind | meaning |
|---|---|
| `hello\t<version>\tviews=...` | a new connection. hijackwatch starts a new snapshot: its current route table is cleared and rebuilt |
| `snapshot_end\t<lines>` | everything before this line was the snapshot. Open cases not seen again in the snapshot are closed |
| `keepalive\t<UTC time>` | every 30 s |
| `error\t<text>` | logged, the server then closes |

### Fields used

Field numbers start at 0. Lines with fewer fields than the minimum are bad lines.

`unicast_prefix` (at least 32 fields):

| # | name | use |
|---|---|---|
| 0 | action | `add` or `del` |
| 4 | router_ip | router address |
| 7 | peer_ip | peer address |
| 8 | peer_asn | peer AS |
| 9 | timestamp | UTC, `2026-10-28 05:05:36.749433` |
| 10, 11 | prefix, prefix_len | the route |
| 12 | isIPv4 | `1` or `0`, must match the prefix |
| 14 | as_path | leading space, AS separated by spaces. `{a,b}` AS_SET, `(a b)` CONFED_SEQUENCE |
| 15 | as_path_count | path length |
| 16 | origin_as | last AS. An AS_SET with two or more AS ends as the text `{a,b}` (no single origin, RFC 6811) |
| 21 | community_list | space separated, used for blackhole communities |

A `del` line carries no attributes except `origin_as`, which Bongsudae fills
with the origin of the route it removes (empty if it never saw that route).
Default routes (`/0`) and multicast prefixes are ignored.

`peer` (at least 10 fields): 0 action (`up` / `down`), 6 router_ip,
7 timestamp, 8 remote_asn, 9 remote_ip. A `down` closes the open cases of that
router and peer.

`router` (at least 11 fields): 0 action (`init` / `term`), 2 name,
4 ip, 10 timestamp. A `term` closes the open cases of that router (Bongsudae
sends no per-peer down for it). The `init` name is shown on the screens.

### Limits

A line longer than 1 MiB is dropped and counted. Bad lines are counted and
skipped; the previous state is kept.

## 2. Haetae `/json-delta`

Config : `[rpki] url = http://host:port/json-delta`, `[rpki] interval = 10m`.

### Full copy

`GET <url>` returns the whole table:

```json
{"reset": true, "session": "57885", "serial": 3480,
 "announced": [
   {"type": "routeOrigin", "asn": "AS13335", "prefix": "1.0.0.0/24", "maxLength": 24},
   {"type": "aspa", "customer": "AS43", "providers": ["AS293"]}
 ]}
```

- `routeOrigin` = a VRP (origin AS, prefix, maxLength), used for ROV (RFC 6811).
- `aspa` = customer AS and its provider ASes, used for ASPA verification.
- Other types (for example `routerKey`) are ignored.

### Changes since a serial

`GET <url>?session=<session>&serial=<serial>` returns only what changed:

```json
{"session": "57885", "serial": 3482, "fromSerial": 3480,
 "announced": [ ... ], "withdrawn": [ ... ]}
```

`withdrawn` has the same item shape. hijackwatch applies a delta only if
`session` equals its own and `fromSerial` equals its current serial. If Haetae
no longer has that history (or the session changed) it answers with a full
copy (`"reset": true`) instead, and hijackwatch replaces its table.

### Safety checks

- The full copy is requested at start and when a delta cannot be applied;
  Haetae limits full copies to one per minute.
- A delta that withdraws more than 10 000 entries and more than 30 % of the
  VRPs is not applied, and a full copy that is more than 30 % smaller than the
  current table is not applied either (the previous table stays).
- At most 20 million entries and a bounded body size are accepted.
- The last full copy is saved as `rpki.json` in the state directory. If
  Haetae cannot be reached at start, that copy is used. Without any RPKI table
  hijackwatch does not start reading BGP.
