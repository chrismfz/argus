# argus panoptes

Real-time NetFlow/IPFIX enrichment, detection, and mitigation engine for autonomous systems. Written in Go.

Processes live traffic from MikroTik (and other) routers, enriches flows with ASN, GeoIP, BGP paths, reverse DNS, and SNMP interface data, then feeds a built-in telemetry dashboard and detection engine — with no external databases required.

---

## Architecture

```
MikroTik CCR / Router
        │
        │  NetFlow v9 / IPFIX (UDP 2055)
        ▼
┌─────────────────────────────────────────────────────┐
│                      argus                          │
│                                                     │
│  ┌─────────────┐   ┌──────────────────────────┐    │
│  │  Collector  │──▶│  Enrichment Pipeline     │    │
│  │  (NetFlow)  │   │  GeoIP · BGP · SNMP      │    │
│  └─────────────┘   └──────────┬───────────────┘    │
│                               │                     │
│              ┌────────────────┼────────────────┐    │
│              ▼                ▼                ▼    │
│  ┌───────────────┐  ┌──────────────┐  ┌─────────┐  │
│  │   Telemetry   │  │  Detection   │  │   BGP   │  │
│  │  Aggregator   │  │   Engine     │  │ Speaker │  │
│  │  (in-memory)  │  │  Rules + ML  │  │(GoBGP)  │  │
│  └──────┬────────┘  └──────┬───────┘  └────┬────┘  │
│         │                  │               │        │
│         ▼                  ▼               ▼        │
│  ┌─────────────┐  ┌──────────────┐  ┌──────────┐   │
│  │  Dashboard  │  │  SQLite DB   │  │ Blackhole │   │
│  │  (embedded) │  │  detections  │  │  BGP ann. │   │
│  │  :9600      │  │  blackholes  │  │           │   │
│  └─────────────┘  └──────────────┘  └──────────┘   │
└─────────────────────────────────────────────────────┘
        │
        │  eBGP session (port 179)
        ▼
  MikroTik CCR2004
  (full RIB → argus, blackhole routes ← argus)
```

---

## Features

### Enrichment
- **ASN + name** via MaxMind GeoLite2-ASN (auto-downloaded, auto-updated)
- **Country + city** via MaxMind GeoLite2-City
- **BGP AS path** from full RIB received over eBGP session to the router
- **SNMP interface names** — maps `INPUT_SNMP`/`OUTPUT_SNMP` field indices to real names (e.g. `sfp1-Synapsecom`, `sfp2-GRIX`)
- **Reverse DNS (PTR)** — on-demand via detection engine and `/infoip` API

### Telemetry dashboard
Self-contained, embedded HTML served directly from the argus binary. No Grafana, no ClickHouse, no external dependencies required.

- **Overview** — total in/out bytes, throughput chart (bytes/min), top 10 inbound/outbound ASNs
- **Traffic by AS** — ranked ASN tables with traffic bars and "via" interface column, AS Sankey charts
- **Hosts & Ports** — top destination/source IPs, destination port heatmap
- **History** — per-ASN historical comparison across daily/weekly/monthly/yearly snapshots
- **Snapshots** — manual snapshots with notes; automatic midnight snapshots stored in SQLite
- **Upstreams** — per-upstream-interface throughput charts (Synapsecom, GR-IX, failover), upstream × ASN Sankey
- **Flows** — Flow Explorer over the raw flow log (filters, time-range chips,
  traffic-over-time + top-talkers charts, CSV export) and Daily History charts
  (per-IP daily in/out, per-ASN stacked top talkers) from the Tier-2 rollups
- **⚡ Live Flows** — real-time flow debug table with direction analysis, IP/ASN filter, mismatch highlighting
- **🔬 Raw Fields** — raw NetFlow field inspector (field ID → raw value), freeze-on-hover, sample rate control

**Direction classification** (MikroTik sends `FlowDirection=0` for all flows — confirmed):
1. `INPUT_SNMP` / `OUTPUT_SNMP` interface index matched against `upstream_interfaces` config list. With several routers, use `upstream_interfaces_by_exporter`, which gives the list per exporter IP, because ifindex values are only unique per device.
2. IP prefix matching against `my_prefixes`
3. Raw `FlowDirection` field (last resort, always 0 from MikroTik)

### Detection engine
Rule-based detection with configurable actions and automatic BGP blackholing.

**Actions:** `alert` (writes to `detections.log`), `blackhole` (BGP announces /32 with community)

**Rule conditions:** `proto`, `tcp_flags` (`SYN`, `ACK`, `SYN-ACK`, or `SYN-ONLY` = SYN without ACK, which ignores return traffic of your own connections), `dst_port`/`src_port` (single, list, or range), `direction` (ingress/egress), `same_dst_ip`, `same_dst_port`, `same_src_ip`, `unique_dst_ips`, `unique_dst_ports`, `min_flows`, `min_unique_src_ips`, `min_avg_pps`, `min_bytes`, `min_total_bytes`, `nat_present`, `ttl_min`/`ttl_max`, `only_prefixes`, `exclude_src_ips`, `exclude_dst_ips`, `exclude_src_countries` (ISO codes, e.g. `[GR]`; looked up in the local GeoIP database, and a source with no known country is never excluded)

**Escalating blackhole TTLs** — each repeated offense gets a longer block:
```
blackhole_time: [14400, 28800, 57600, 86400, 2592000]
# offense 1→4h, 2→8h, 3→16h, 4→24h, 5+→30 days
```
`0` as a step means permanent. The shipped rules end at 30 days instead, because cloud IPs get reassigned and a permanent blackhole on a recycled address can cut off a service someone needs.

**Protection list** (`etc/exclude.detections.conf`) — IPs and CIDRs never blackholed, hot-reloaded via fsnotify

**Self-protection** (`self_protection:`, on by default): argus' own addresses are never blackholed: the host's interface addresses, `bgp.bgp_listener` `listen_ip` / `router_id` / `peer_ip`, and the `routeros.address` host (literal IPs only; hostnames are not resolved). Blackholing the argus host would cut its own BGP session, since the router drops the keepalives and the session flaps until the TTL runs out. Skips are recorded in `blackhole_events` as `protection: protected (argus itself: …)`. The list is logged at startup (`[SAFEGUARD] self-protection: …`).

**Protection feeds** (`protection_feeds:`, on by default): published CDN edge ranges are kept on the protection list automatically. The default feed is Cloudflare's.
- **Why:** an edge talks to many of your IPs on 80/443 for its visitors, so horizontal-scan rules match it. Blackholing it stops no attacker and breaks every site behind it for that edge's visitors.
- **Refresh:** argus fetches each feed every `refresh` (24h) and caches it in `cache_dir`, so a restart without network still protects. A failed or refused refresh is retried after `retry_min` (5m), doubling up to `refresh`.
- **Guards:** an answer is accepted only within the bounds of cfm's `build_trusted_proxies.py`:
  - public unicast CIDRs, none broader than /12 (v4) or /28 (v6);
  - `min_prefixes`..`max_prefixes`;
  - no halving of the prefix count or the covered space, and no doubling of the space.

  A refused or failed fetch keeps the last good list. To accept a deliberate large change, delete the cache file. The bounds are configurable (`min_ipv4_prefixlen`, `min_ipv6_prefixlen`, `max_space_growth`, `min_shrink`, `fetch_timeout`, `max_body_bytes`).
- **Effect:** stored blackholes a feed now covers are withdrawn on the next protection tick and reported unblocked to CFM.
- **Alerts:** with `suppress_alerts` (default on), feed-covered IPs also skip a rule's `alert` action, so CDN edges do not fill `detections.log` or page anyone. Exclusions still only stop blackholes.
- **Audit:** skipped blackholes of feed-covered IPs are recorded at most once per `skip_event_interval` (24h) per IP, so they do not crowd the row-capped `blackhole_events`. Other protected IPs keep the audit log's 60s per-IP cooldown.
- **Status:** `GET /detection/protection-feeds[?ip=x]`.

**SQLite persistence** — detection counts, active blackholes, and blackhole history survive restarts; active blackholes are re-announced on startup

**Mail egress memory** (`mailwatch:`, on by default) — every TCP flow from one of
your addresses to a remote mail port (25/465/587) is counted per sender into
5-minute buckets: flows, bytes, distinct destination IPs and ASNs, top
destinations. A long-lived row per sender remembers when it first and last sent
mail. Rules only see the last 60s; this history is what tells a sender that has
always mailed from one that started yesterday. The **Mail** page (`/mail`) lists
senders with their activity, alerts, and a per-IP drill-down (timeline, top MXs
and ASNs).

After each bucket, two **baseline alerts** are evaluated per sender. Each one is
logged, stored in `mail_egress_alerts`, and sent to the alerter contacts as
source `detection`:
- `new_sender`: an IP that never sent mail reaches `new_sender_min_dsts`
  distinct destinations (default 10). This alert is off until the history is
  `learning_period` old (7d).
- `spike`: distinct destinations in a bucket ≥ `spike_factor` × the sender's own
  p95 over `baseline_window` (default 5× over 7d), and never below
  `spike_min_dsts` (50). It is `critical` at 4× that floor.

Both are rate-limited per (sender, port, kind) by `cooldown` (1h). They are
alert-only and nothing is blackholed.

### ML anomaly detection
Unsupervised scoring pipeline running alongside rules, catching unknown threat patterns:

- **Isolation Forest** — trained on rolling baseline of per-source feature vectors
- **HBOS** — Histogram-Based Outlier Score, per-feature density estimation  
- **eHBOS** — ensemble HBOS over random feature subspaces
- **Fusion** — configurable weighted combination: `fused = w_iforest·if + w_hbos·hbos_norm + w_ehbos·ehbos_norm`
- **Memory layer (EWMA)** — per-IP risk accumulation with debt tracking and spike flags, writes to `risk.log`
- **Hot-reloadable config** — change thresholds, weights, and allowlists without restart

Feature vector per source: `packets/sec, bytes/sec, mean_pkt_size, unique_dst_ips, unique_dst_ports, tcp_syn_ratio, icmp_share`

### BGP control
- Embedded GoBGP speaker with full eBGP session to the router
- Receives full RIB on startup (used for AS path enrichment of all flows)
- Announces /32 blackhole routes with BGP communities on detection
- Auto-withdraws after configurable TTL with CFM reporting support
- Restores active blackholes on restart from SQLite

---

## Configuration

```yaml
# etc/config.yaml

collectors:
  netflow:
    config:
      bindaddr: 0.0.0.0
      bindport: 2055

bgp:
  bgp_listener:
    enabled:      true
    listen_ip:    "116.203.217.190"   # argus server IP
    peer_ip:      "84.54.49.1"        # router IP
    asn:          65001               # argus internal ASN
    local_asn:    65001
    remote_asn:   216285              # router ASN
    store_aspath: true

maxmind:
  enabled:     true
  account_id:  "000000"
  license_key: "YOUR_KEY"
  db_path:     "/opt/argus/data/geoip"
  editions:    [GeoLite2-ASN, GeoLite2-City]
  check_every: 24h
  min_age:     72h

my_asn: 216285
my_prefixes:
  - 84.54.49.0/24
  - 194.153.116.0/24
  - 2a14:4280::/29

# Interface indices from /snmp/interfaces — primary direction signal
upstream_interfaces:
  - 2    # sfp1-Synapsecom (transit)
  - 3    # sfp2-GRIX (IX)
  - 9    # sfp8-failover

snmp:
  enabled:   true
  target:    "84.54.49.1"
  community: "public"
  port:      161
  timeout:   2
  retries:   3

dns:
  nameserver: "1.1.1.1"

timezone: "Europe/Athens"
enrich: "geoip, bgp, snmp"

auth:
  db_path:         /opt/argus/etc/auth.db
  session_db_path: /opt/argus/etc/auth_sessions.db  # optional; isolates session writes
  session_ttl:     8h
  idle_timeout:    30m
  secure_cookie:   true
  cookie_name:     __Host-argus-sid

detection:
  enable_detection_engine: true
  rules_config: /opt/argus/etc/detection.yml
  flow_cache_max_window: 60s

  anomaly:
    enabled:        true
    window:         60s
    interval:       10s
    retrain_every:  40m
    trees:          256
    sample_size:    1024
    contamination:  0.012
    weights:        { iforest: 0.20, ehbos: 0.50, hbos: 0.40 }
    allow_asns:     [13335, 216285, 8075, 15169]  # suppress known-good ASNs
    print_above_mean_percent: 25

  memory:
    enabled:   true
    interval:  10s
    log_path:  /opt/argus/risk.log
    alpha:     0.30    # EWMA smoothing (higher = shorter memory)
    theta:     0.65    # debt accumulation pivot
    tau_risk:  0.85    # threshold for risk.log entry (higher = quieter)

api:
  listen_address: "0.0.0.0"
  port: 9600
  tokens:
    - "your-secret-token"
  allow_ips:
    - "127.0.0.1"
    - "84.54.49.0/24"

debug_api:
  enabled:        true
  listen_address: "127.0.0.1"
  port:           9601
  require_token:  false
```

---

## Detection rules

```yaml
# etc/detection.yml
rules:
  - name: syn_flood
    proto: tcp
    tcp_flags: SYN
    direction: ingress
    same_dst_ip: true
    min_flows: 5000
    min_avg_pps: 1000
    time_window: 20s
    action: alert,blackhole
    blackhole_count: 30
    blackhole_next_hop: 192.0.2.1
    blackhole_communities: ["65001:666"]
    blackhole_time: [14400, 28800, 57600, 86400, 2592000]

  - name: horizontal_scan
    proto: tcp
    direction: ingress
    same_dst_port: true
    unique_dst_ips: 80
    min_flows: 150
    time_window: 20s
    action: alert,blackhole
    blackhole_count: 30
    blackhole_next_hop: 192.0.2.1
    blackhole_communities: ["65001:666"]
    blackhole_time: [14400, 28800, 57600, 86400, 2592000]
```

Add IPs and CIDRs that should never be blackholed to `etc/exclude.detections.conf` (one per line, comments with `#`, hot-reloaded on change).

---

## Building and running

```bash
# Build
make build

# Run (config auto-detected relative to binary location)
./bin/argus

# Explicit config path
./bin/argus --config /opt/argus/etc/config.yaml

# Install/refresh the systemd unit + logrotate config into place
# (drops etc/systemd/system/argus.service → /etc/systemd/system/ and
#  etc/logrotate.d/argus-rotate → /etc/logrotate.d/argus, then daemon-reload;
#  paths are the same on Debian/Ubuntu/RHEL clones and overridable, e.g.
#  `make install DESTDIR=/tmp/stage`)
sudo make install
systemctl enable --now argus     # first time only
sudo systemctl restart argus     # to pick up unit changes on later re-installs
```

## MikroTik setup

This section documents the complete RouterOS configuration required for argus to function correctly.
The BGP session in particular requires
specific policy plumbing to give argus its full RIB, accept blackhole announcements safely, and
prevent internal/blackhole routes from leaking to peers.

---

### 1. Blackhole next-hop route

```
# RFC 5635 / RFC 7999 discard address. This static blackhole route must exist so that
# when argus announces a /32 with next-hop 192.0.2.1, the router has somewhere to
# forward it — i.e. into a black hole. Without this, the BGP route is accepted but
# traffic silently continues to flow because the next-hop is unreachable.
/ip route add dst-address=192.0.2.1/32 blackhole comment="BGP Blackhole Nexthop"
```

---

### 2. BGP community list

```
# A named community list that maps the blackhole signal communities to a label the
# routing policy engine can reference. This serves two purposes:
#   - The argus BGP peer uses it in input.accept-communities to only install routes
#     that carry the blackhole tag (see peer config below).
#   - Additional upstream blackhole communities (e.g. your transit's RTBH community)
#     can be added here so the same policy covers both argus-originated and
#     transit-triggered blackholes.
/routing filter community-list
add communities=65001:666 list=blackhole-mark   # argus internal blackhole signal
add communities=<your-transit-rtbh> list=blackhole-mark   # e.g. transit RTBH community
```

---

### 3. Routing filter chains

Three filter chains are required. None of them are optional.

```
# ── blackhole-input-filter ────────────────────────────────────────────────────
# Applied on the input side of the argus BGP session.
# Accepts all routes coming from argus unconditionally. The community-based
# guard happens at the peer level (input.accept-communities), not here.
/routing filter rule
add chain=blackhole-input-filter rule=accept


# ── blackhole-out ─────────────────────────────────────────────────────────────
# Applied on the output side of any peer that should NOT receive blackhole routes.
# Drops any route carrying a community from the blackhole-mark list before it is
# sent out. This prevents blackhole /32s from leaking to your transit, IX peers,
# route collectors, or any other eBGP session — which would cause those peers to
# also null-route traffic toward your customers, or flag you as a route hijacker.
add chain=blackhole-out \
    rule="if (bgp-communities any-list blackhole-mark) { reject }"


# ── no65001-out ───────────────────────────────────────────────────────────────
# Applied on the output side of any session used for route collection / visibility
# (bgptools, RIPE RIS, RouteViews, etc.).
# Drops routes that have AS65001 in the AS path. AS65001 is the internal ASN
# used by the argus BGP speaker — these routes must never be exported to the
# public internet. Also drops RFC1918 space as a safety net.
add chain=no65001-out rule="if (bgp-as-path 65001) { reject }"
add chain=no65001-out rule="if (dst in 10.0.0.0/8 || dst in 172.16.0.0/12 || dst in 192.168.0.0/16) { reject }"
add chain=no65001-out rule=accept
```

---

### 4. BGP peer (argus / "watchdog")

This is the core of the integration. The peer config is substantially more involved than
a basic `remote-as=65001` entry.

```
/routing bgp connection
add \
    name=watchdog \
    comment="argus panoptes — NetFlow enrichment + blackhole control" \
    \
    # Dual-stack: argus enriches both IPv4 and IPv6 flows and can blackhole both.
    afi=ip,ipv6 \
    \
    as=<your-ASN> \
    local.address=<router-IP> \
    remote.address=<argus-IP>/32 \
    .as=65001 \
    .role=ebgp \
    multihop=yes \
    \
    # ── Input (router → argus) ────────────────────────────────────────────────
    # Only install routes from argus that carry a recognised blackhole community.
    # Without this, argus could announce any prefix and the router would install
    # it — a significant security risk. With it, only community-tagged /32s land
    # in the RIB as blackhole routes.
    input.accept-communities=blackhole-mark \
    input.filter=blackhole-input-filter \
    \
    # ── Output (argus ← router) ───────────────────────────────────────────────
    # Redistribute all route sources so argus receives the full RIB. This is what
    # enables BGP AS path enrichment for every flow: argus does a longest-prefix
    # match against this RIB to determine which AS path traffic is using.
    output.redistribute=connected,static,bgp \
    \
    # Keep BGP attributes (communities, local-pref, MED) on outbound updates so
    # argus can see the full policy context of each route, not just the prefix.
    output.keep-sent-attributes=yes \
    \
    # Do not strip AS65001 from the path before sending to argus. If private ASNs
    # were removed, argus would lose visibility of its own announcements in the RIB
    # and could not verify blackhole routes it previously sent.
    .remove-private-as=no \
    \
    # Send all available paths for each prefix, not just the best path. This gives
    # argus multi-path visibility — important for detecting asymmetric routing and
    # for the routewatch path quality comparison module.
    add-path-out=all \
    \
    routing-table=main
```

---

### 5. NetFlow export

```
# Enable NetFlow. sampling-interval and sampling-space control how many packets
# are sampled per flow export.
#
# sampling-interval=1 sampling-space=1 means every packet is counted (1:1 ratio).
# This gives argus the most accurate data for detection and telemetry, and is the
# recommended starting point for networks under ~1 Gbps sustained.
#
# If you observe high CPU on the router or excessive UDP traffic toward the argus
# server, step up sampling-interval in powers of 10 (10, 100, 1000). At 1:100 the
# detection engine still catches DDoS patterns reliably — the statistical loss only
# meaningfully affects low-pps anomalies. For a CCR2004 at typical SME/ISP load,
# 1:1 is fine.
/ip traffic-flow set enabled=yes sampling-interval=1 sampling-space=1

# v9-template-refresh=30 forces the router to resend the flow template every 30
# data packets. Without this, if argus restarts or the UDP stream is interrupted,
# it may receive flow records before it has seen the template and will drop them
# silently. 30 is conservative and safe; you can raise it to 100 if you want to
# reduce template overhead on high-volume links.
/ip traffic-flow target add \
    dst-address=<argus-IP> \
    port=2055 \
    version=9 \
    v9-template-refresh=30
```

---

### 6. SNMP

```
# argus uses SNMP to resolve INPUT_SNMP / OUTPUT_SNMP interface indices in flow
# records to human-readable names (e.g. index 2 → "sfp1-Synapsecom"). Without
# this, the direction classification and the /snmp/interfaces endpoint will not
# work. The default "public" community is disabled by default on modern RouterOS —
# you must create a dedicated community and reference it in argus config.yaml under
# snmp.community.
/snmp community add name=<your-community> addresses=<argus-IP>/32
/snmp set enabled=yes
```

---

### 7. API access (required for routewatch auto-mitigation)

```
# The routewatch module uses the MikroTik REST API to apply and revert routing
# filter rules automatically (api_assisted and api_auto mitigation modes).
# Restrict the API service to the management network and the argus server IP only.
# Never expose the API on a public interface.
/ip service set api address=<mgmt-subnet>,<argus-IP>
/ip service set api-ssl address=<mgmt-subnet>,<argus-IP>

# Create a dedicated user with the minimum permissions required. The apiOnly group
# below grants API and REST-API access but explicitly denies local console, reboot,
# and other sensitive capabilities.
/user group add name=apiOnly \
    policy="ssh,read,write,api,rest-api,!local,!telnet,!ftp,!reboot,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon"

/user add name=argus group=apiOnly password=<strong-password>
```

---

### Summary of what each piece does

| Config item | Why it is needed |
|---|---|
| `192.0.2.1/32 blackhole` route | Provides a valid discard next-hop so BGP blackhole /32s actually drop traffic |
| `blackhole-mark` community list | Translates community strings into a named policy object reusable across filter chains |
| `blackhole-input-filter` | Accept-all on the argus-facing input; the real guard is `input.accept-communities` |
| `input.accept-communities=blackhole-mark` | Only installs routes from argus that carry the blackhole tag — prevents arbitrary prefix injection |
| `blackhole-out` filter chain | Prevents blackhole /32s from leaking to transit, IX, or collectors — critical for operational safety |
| `no65001-out` filter chain | Prevents argus-internal AS65001 routes and RFC1918 space from appearing in public route tables |
| `output.redistribute=connected,static,bgp` | Sends the full RIB to argus — required for AS path enrichment of every flow |
| `output.keep-sent-attributes=yes` | Preserves BGP communities and policy attributes in the stream to argus |
| `output.remove-private-as=no` | Keeps AS65001 visible so argus can track its own announcements in the RIB |
| `add-path-out=all` | Multi-path visibility for routewatch path quality and asymmetric routing detection |
| `afi=ip,ipv6` | Dual-stack RIB and dual-stack blackhole capability |
| `v9-template-refresh=30` | Ensures argus always has a valid flow template after restarts or UDP gaps |
| `sampling-interval=1 sampling-space=1` | 1:1 flow sampling for maximum detection accuracy |
| SNMP community (custom, not "public") | Required for interface index → name resolution; default "public" is disabled in RouterOS |
| API service IP restriction + apiOnly group | Least-privilege access for routewatch auto-mitigation; never expose the API publicly |

```


---

## API reference

All endpoints require `Authorization: Bearer <token>` header and source IP in `allow_ips`. Telemetry and dashboard endpoints (`/tel/*`, `/dashboard`, `/debug/*`) are IP-only (no token required).

| Endpoint | Method | Description |
|---|---|---|
| `/infoip?ip=x` | GET | GeoIP, ASN, PTR, BGP AS path for any IP |
| `/status` | GET | Enrichment subsystem health |
| `/bgpstatus` | GET | Peer state, uptime, message counters |
| `/bgpannouncements` | GET | Full adj-in RIB from the router |
| `/announce` | POST | Manually announce a prefix |
| `/withdraw` | POST | Manually withdraw a prefix |
| `/announcements` | GET | Currently announced prefixes |
| `/blackhole-list` | GET | Active blackholes with enrichment metadata |
| `/blackhole-search?ip=x` | GET | Check if a specific IP is blackholed |
| `/mailwatch/senders?hours=24` | GET | Our IPs that sent to remote mail ports, busiest first, with first/last seen and a per-bucket sparkline |
| `/mailwatch/ip?ip=x&hours=168` | GET | One sender's mail buckets, memory row and top destinations/ASNs |
| `/detection/protection-feeds?ip=x` | GET | Protection feeds (CDN ranges): prefix counts, last refresh/error; with `ip`, which feed covers it |
| `/mailwatch/alerts?hours=168&ip=x` | GET | Stored mail egress baseline alerts (new sender / spike), newest first |
| `/mail` | GET | Mail egress page |
| `/snmp/interfaces` | GET | Live interface traffic via SNMP |
| `/flush` | POST | Withdraw all BGP announcements + clear DB |
| `/overview` | GET | Network front page: per-uplink traffic (mirrored in/out), KPIs, uplink utilisation, top networks with exit path, routing insights, events, top hosts. Configure `overview.uplinks` to label uplinks, mark transit vs IX and set capacities |
| `/api/overview` | GET | JSON behind `/overview` (`range=1h\|24h\|7d\|30d`) |
| `/api/overview/networks` | GET | Top networks + routing insights (`range`, `dir=both\|in\|out`), cached `overview.networks_cache_seconds` |
| `/dashboard` | GET | Embedded telemetry dashboard | (now "Traffic" in the nav)
| `/hosts` | GET | "My Hosts" per-local-host traffic page |
| `/debug/host?ip=x&hours=N` | GET | One local host's in/out series + top peers/ASNs/ports/countries (JSON) |
| `/debug/hosts?hours=N` | GET | Busiest local hosts by bytes (JSON) |
| `/debug/flows` | GET | Live flow debug page |
| `/debug/rawflows` | GET | Raw NetFlow field inspector |
| `/debug/memstats` | GET | Memory census: Go runtime stats, process RSS, per-component element counts |
| `/mcp` | POST | Embedded read-only MCP server (host_traffic, top_local_talkers, infoip, interfaces, flow_search; routing: top_asns, upstream_traffic, route_lookup, asn_routes, transit_overview, bgp_sessions, bgp_events); bearer/allow_ips auth. Disable with `api.mcp_enabled: false` |

---

## Debugging a running daemon (`argus debug`)

When argus misbehaves — RSS climbing over weeks, CPU pegged, goroutines stuck —
run the one-shot diagnostic capture **on the server** (loopback needs no token):

```bash
argus debug                 # instant: memory census + heap/goroutine profiles
argus debug --cpu 30        # additionally capture a 30s CPU profile
argus debug -h              # all flags (--output, --keep, --api, --no-pprof)
```

It writes a bundle to `debug-bundles/<UTC-timestamp>/` (last 10 kept) and prints
`summary.txt` — the scannable answer to "where did the memory go":

- **Process RSS vs Go heap** (from `/proc` + runtime stats) — distinguishes heap
  growth from idle-but-unreleased pages;
- **Top allocation sites by in-use bytes**, parsed from the symbolized heap
  profile — no `go tool pprof` needed on the host (the raw `heap.pb.gz` /
  `allocs.pb.gz` are also saved for offline `go tool pprof` analysis);
- **Component census** — element counts of every long-lived structure: BGP RIB
  paths (cidranger), rib-watcher prefixes/alt-paths, GeoIP caches (per-IP,
  unbounded), PTR cache, telemetry rings, flowstore accumulators, detection
  flow cache, flow-log queue depth/drops;
- goroutine dumps (`debug=1` + full stacks).

The census alone is available live at `GET /debug/memstats` (IP-only). Compare
two bundles taken hours apart: the component whose count grows with uptime while
traffic is steady is your leak.

---

## Storage and logs

**SQLite** (`detections.sqlite`) — single file, no setup required:
- `detections` — rule hit counts per IP, persistent across restarts
- `blackholes` — active blackhole records with TTL and enrichment metadata
- `blackhole_events` — full announce/withdraw/expire audit trail
- `snapshots` — telemetry snapshots (daily/weekly/monthly/yearly + manual)
- `flowstore_*` — per-ASN aggregates: 5-min timeline + 30-min detail tables
  (top IPs, prefixes, ports, protocols, countries, TCP flags)
- `flowstore_daily_*` — Tier-2 daily rollups: each complete day's detail is
  rolled up (top IPs/prefixes/ports/countries/proto per ASN, plus a per-IP daily
  total that survives even for IPs that never topped an ASN bucket) and kept far
  longer (`daily_retention_days`, default 2 years) so per-ASN history degrades
  gracefully instead of vanishing at the 7-day detail cliff. Inspect via
  `GET /debug/rollup?ip=<ip>` or `?asn=<n>&days=<n>`
- `flowstore_daily_asn_iface` — daily bytes per (remote ASN, direction,
  upstream interface), rolled from the 5-min per-interface timeline before it is
  pruned (backfilled at startup from whatever whole days the timeline still
  holds). Each day's tail — ASNs below `daily_asn_iface_min_share` (default
  1e-6) of the day's bytes — is folded into one "others" row per direction and
  interface, so totals stay exact (~8k rows/day instead of ~53k). Kept for
  `daily_retention_days`; it is what lets the MCP `top_asns` tool answer 30-day
  windows in under a second
- `telemetry_*_buckets` — per-minute global/ASN/interface time series. A flow
  record's bytes are spread over the minutes it covered (here and in the
  flowstore 5-min timeline), up to `ingest.spread_max_minutes` (default 30;
  set it ≥ the router's active flow timeout, 1 = book in the arrival minute)
- `mail_egress_buckets` / `mail_egress_senders` — outbound mail per sender
  (5-min buckets, `retention.mail_egress` default 30d) and the per-sender memory
  (pruned when idle for `retention.mail_egress_senders`, default 365d)
- `mail_egress_alerts` — mail egress baseline alerts (`retention.mail_egress_alerts`, default 90d)

**Raw flow log** (`flows.sqlite`, optional — off by default) — the forensic
store. When `flowlog.enabled: true`, every enriched flow (5-tuple + bytes,
packets, interfaces, ASNs, direction) is appended to a dedicated SQLite file and
pruned **by size** (`max_gb`, default 20) rather than age — argus keeps the most
recent N GB of every flow and reuses freed space, so the file stabilises near the
budget instead of growing forever. This is what answers *"what did IP X do at
03:00 last Tuesday?"* — a question the aggregated tables (top-N, rolled up)
cannot. Writes never block ingest: if the writer falls behind, flows are dropped
and counted. Inspect it at `GET /debug/flowlog?ip=<ip>` (IP-only, JSON), e.g.
`/debug/flowlog?ip=1.2.3.4&since=1721000000&limit=200` — or just `/debug/flowlog`
for row count and on-disk size.

**In-memory ring buffer** — 1440 one-minute buckets (24h) for telemetry metrics. Snapshots persist to SQLite at midnight automatically.

**Retention & caps are configurable** (see the `flowstore:`, `telemetry:`, and
`retention:` sections in `etc/config.yaml.example`). Unset values keep the
historical defaults — flowstore detail 7d / timeline 30d with top-50 IPs,
top-20 prefixes, top-10 ports per 30-min bucket; telemetry buckets 30d;
detections/alert/blackhole history 90d; daily snapshots 400d; risk events 7d,
capped at 1,000,000 rows. Set a value negative to keep data forever
(retentions / row caps) or write everything tracked (top-N caps). argus logs
its effective settings and current SQLite footprint at startup so you can size
retention against your disk.

**Reclaiming disk (`detections.sqlite`).** Retention *deletes* rows on the
1-minute cleanup ticker, but by default SQLite never returns freed pages to the
OS — a file that once ballooned stays big, full of reusable free pages. argus
keeps both halves in check through the `storage:` config section:

- **WAL.** Every `wal_checkpoint_interval` (default 5m) argus runs a PASSIVE
  checkpoint and then `PRAGMA wal_checkpoint(TRUNCATE)`, which shrinks the
  `-wal` to zero. TRUNCATE waits at most 250ms for readers, so it never locks
  writers out for long; if a reader is still active it retries on the next tick. The PASSIVE autocheckpoint alone cannot reset the WAL while
  the API keeps a constant read load on the pool. `journal_size_limit` (64 MiB)
  is also set on every pooled connection.
- **Main file.** On the same tick argus runs
  `PRAGMA incremental_vacuum(incremental_vacuum_pages)` (default 2000 pages,
  about 8 MiB). This only works once the file has been converted to
  `auto_vacuum=INCREMENTAL`, which is a one-off offline step. argus logs a
  reminder once until the conversion is done.
- **Write batching.** Bulk background writes (the 30-min flowstore detail
  flush, daily rollups, and the flowstore/telemetry prunes) commit every
  `write_batch_rows` rows (default 5000). One huge transaction would hold the
  database's single write lock for tens of seconds, and every other writer
  would fail with `SQLITE_BUSY`. Set it negative for the old
  one-transaction behaviour.

To convert (and compact) an existing file, stop argus briefly. First dump the
tiny live-state tables as insurance. Then run the conversion:

```bash
sqlite3 detections.sqlite '.dump blackholes whitelist' > critical.sql
sqlite3 detections.sqlite 'PRAGMA auto_vacuum=INCREMENTAL; VACUUM;'
```

The `VACUUM` rewrites the whole file and needs free disk about equal to the
*compacted* size, so let the ticker prune first. Never just `rm` the file, or
active blackholes are lost on the next restart.

**Log files:**
| File | Contents |
|---|---|
| `detections.log` | Rule-based detection alerts with enrichment |
| `blackholes.txt` | Blackhole announce/withdraw audit trail |
| `anomalies.log` | ML anomaly engine scored events |
| `risk.log` | EWMA memory layer risk tracking |
| `/var/log/argus/output.log` | Main process log (systemd) |

---

## CLI

```bash
./flow-cli.sh
# Interactive menu:
#  /infoip        — look up any IP (ASN, PTR, BGP path, communities)
#  /bgpstatus     — peer state and message counters
#  /blackhole-list — active blackholes with metadata
#  /snmp/interfaces — live interface stats from router
#  /announce      — manually blackhole a prefix
#  /withdraw      — remove a blackhole
#  /flush         — emergency: withdraw everything, clear all detections
```


## Nginx 

 1. place the config
sudo cp argus.example.tld.conf /etc/nginx/sites-available/argus.example.tld
sudo ln -s /etc/nginx/sites-available/argus.example.tld /etc/nginx/sites-enabled/

 2. create htpasswd
sudo htpasswd -c /etc/nginx/.htpasswd chris

 3. test + reload
sudo nginx -t && sudo systemctl reload nginx

 4. when DNS is pointed, get the cert (modifies the config automatically)
sudo certbot --nginx -d argus.example.tld
