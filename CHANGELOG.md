# Changelog

All notable changes to argus are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project
does not yet cut versioned releases, so entries are grouped by month until it does.
Every behavior-changing PR must add an entry under **Unreleased**.

## [Unreleased]

### Added
- **Network overview page** (`/overview`, first in the nav; the old
  `/dashboard` stays as "Traffic"). KPI tiles with sparklines (out/in now,
  flows/s, peering share, networks, BGP sessions, blackholes), a mirrored
  in/out chart per uplink for 1h / 24h / 7d / 30d, uplink utilisation, top
  networks with their uplink split and best path, routing insights (peering
  candidates, "direct path but still via transit", the biggest far-side AS
  behind transit), a merged alert + blackhole feed and top hosts. Backed by
  `/api/overview` and `/api/overview/networks` (cached). New `overview:`
  config section: `uplinks` (iface, label, kind transit|ix|other,
  capacity_mbps), `networks_cache_seconds` (300), `insight_min_gb_per_day`
  (10), `insight_transit_share_pct` (90). 30d charts read the daily ASN×iface
  rollup (whole UTC days).
- **Daily ASN × upstream rollup; `top_asns` up to 30 days.** New Tier-2 table
  `flowstore_daily_asn_iface` holds bytes per (day, remote ASN, dir, upstream
  interface), rolled from `flowstore_timeline_iface` for every complete day
  (idempotent, own done-marker table, batched writes) before the timeline is
  pruned, and backfilled at startup from every whole day the timeline still
  holds. It runs at the daily maintenance tick and is retried hourly so
  yesterday is available soon after 01:00 UTC. Retention: the existing
  `flowstore.daily_retention_days` (default 730; negative = forever); rows and
  markers are pruned together. About 60k rows/day on the production AS.
  `QueryASNUpstreamSplit` now reads whole rolled days from it and only the
  partial edges / not-yet-rolled days from the 5-min timeline (same result
  shape). The MCP `top_asns` cap goes from 72h to 720h; windows above 48h are
  the last ceil(hours/24) **complete UTC days** ending today 00:00 UTC, served
  from the rollup alone and clamped to the oldest whole day held (the reply's
  `window_note` says when). Each rolled day folds every (ASN, dir, iface) row
  below `flowstore.daily_asn_iface_min_share` (new knob, default `1e-6` of
  the day's bytes; negative keeps every ASN) into one "others" row per
  (dir, iface): ~53k → ~8k rows/day on production, ~0.45% of bytes, totals
  and per-upstream sums stay exact. `top_asns` reports it as `others` and
  marks `asn_count_is_min`. Measured on production data: a 29-day query reads
  ~228k rows in ~0.45s instead of ~60M timeline rows (~7s per day); the
  startup backfill of 29 days took ~6 min in the background. `gb_per_day` and
  `hours` now use the actual window length. The timeline prune is now skipped for a run if
  this rollup failed (the detail prune stays gated on the detail rollup only).
- **MCP routing / upstream tools.** The embedded MCP server can now answer
  "who exits where, over which path, how fast", not only per-host traffic:
  - `top_asns`: network-wide top remote ASNs over up to 72h, every ASN counted
    (from the 5-min per-interface timeline, no per-host sampling), each split
    per upstream interface and annotated with how the RIB reaches it (dominant
    transit, shortest AS-path). `exclude_upstream=grix` keeps only transit
    traffic. The original 72h cap (the timeline scan reads about 2M rows per
    day, ~7s warm per 24h) is now 720h via the daily ASN × upstream rollup above.
  - `upstream_traffic`: per-upstream average and peak-minute bits/s, share of
    total, and the top ASNs carried on each (ASN split since the daily reset).
  - `route_lookup`: every router path to an IP or prefix (active/candidate,
    AS-path, local-pref, MED, communities). `probe=true` pings the IP from each
    upstream's local peering address and reports RTT/loss per path and the
    fastest one; this is the only tool that sends anything (3 ICMP packets per
    upstream, from the router).
  - `asn_routes`, `transit_overview`, `bgp_sessions`, `bgp_events`: an origin's
    prefixes and best paths, the route-watch overview, and BGP session state
    and history.
  The `/routewatch/status` and `/bgp/sessions` handlers now share their logic
  with the MCP tools (no response change).
- **`exclude_src_countries` rule condition.** A rule can now skip sources by
  GeoIP country (ISO codes, e.g. `[GR]`). The lookup is local and cached per
  source per evaluation. A source with no known country, or a missing GeoIP
  database, is never excluded, so the rule keeps detecting.
  - `slow_syn_scan_ssh` now excludes `GR`. Customers' deploy/sync tools open
    one SSH connection per file at about 20/min, the same rate as throttled
    brute-forcers, so netflow cannot tell them apart. From 2026-11-23 to
    2026-12-07 the rule raised 219 alerts on 166 IPs. The 3 GR sources were
    all residential/CGN lines, one of them a confirmed customer (ticket
    #773055), and none looked like an attacker. CFM's sshd brute-force
    protection still covers GR sources.
- `smtp_brute` excludes 62.74.230.222, a customer's office submitting to
  `mymail.myip.gr:587`. It was 186 of the rule's 195 alerts over
  2026-11-23..12-07 (10-20 a day). The rule is alert-only, so this removes
  noise, not blocks.
- `slow_syn_scan_rdp` now excludes `GR` too. An RDP client reconnecting to a
  customer's Windows VPS easily makes the rule's 8 connections a minute.
  From 2026-08-21 to 2026-12-07 the rule blackholed 4 GR addresses, all
  residential, each once, with nothing else against them in CFM. None of
  its 174 alerts in 2026-11-23..12-07 came from GR.
- **Blackholes no longer become permanent.** The last escalation step of
  every rule in `etc/detection.yml` is now 30 days (`2592000`) instead of `0`
  (permanent). The CFM report gets the same TTL. On 2026-12-08, 1256 of 1337
  active blackholes were permanent, 393 of them on AWS. Cloud addresses get
  reassigned, so a permanent blackhole on a recycled address can silently cut
  off a webhook, API or monitoring service a customer needs. A scanner that
  comes back is caught again on its next run. `0` still means permanent if a
  rule sets it. The 1256 existing permanent blackholes were set by hand in
  `detections.sqlite` to expire on 2027-01-07 15:11 (+02:00).

### Fixed
- **argus could blackhole itself.** A scan from the argus host (nmap from the
  VM, 2026-12-17) matched `generic_scanner`, and argus announced its own /32.
  The router then dropped the BGP keepalives, so the session flapped every
  ~98s, and RouterOS REST and CFM heartbeats failed until the 4h TTL ran out.
  argus' own addresses (host interfaces, BGP listen_ip / router_id / peer_ip,
  the RouterOS API host) are now always on the protection list, apart from
  the editable exclusions. A stored blackhole of one of them is withdrawn
  within a minute of startup. New knob `self_protection.enabled` (default
  true).
- **Flowstore kept only part of each bucket.** The 5-min and 30-min flushes ran
  on tickers started at process start, not on bucket boundaries, so every
  bucket was written by two flushes and the second one `INSERT OR REPLACE`d
  the first. Only the bytes after the ticker's phase survived — 25–45% in
  practice (24h outbound: ~1.0 TB in flowstore vs ~1.5 TB in telemetry). This
  under-counted every flowstore consumer: the 5-min timeline, the detail
  tables, the daily rollups, `top_asns`, `upstream_traffic` and the overview
  networks table (shares between networks were roughly right; volumes were
  not). Flushes now run on the bucket boundaries (+ new
  `flowstore.flush_lag_seconds`, default 10), write only buckets that have
  ended (the current one stays in memory, so the detail top-N caps hold per
  bucket), and every flowstore write adds to an existing row (`ON CONFLICT …
  DO UPDATE SET bytes = bytes + excluded.bytes`). The 5-min timeline write
  now goes through `sqlite.BatchWriter` (`storage.write_batch_rows`) like the
  detail flush. Data already on disk is not repaired.
- **Long flows booked as one-minute spikes.** A router exports a long flow
  once per active timeout (30 min on RouterOS), and argus put all of it in the
  arrival minute: a 30-minute transfer at ~480 Mbps over GR-IX showed as a
  108 GB minute, "14 Gbps" on a 1G port (1.45 Gbps as a 10-min average on the
  overview). Each record's bytes are now spread evenly over the minutes it
  covered (router end − start, anchored on argus' arrival time) in the
  telemetry minute rings and the flowstore 5-min timeline; the flow is still
  counted once, in its arrival minute. New `ingest.spread_max_minutes`
  (default 30, set it ≥ the router's active timeout; 1 = off; negative = no
  limit, max 64 buckets). The flowstore timeline caps it at ~54 min so spread
  bytes never land in a day the daily rollups already rolled (logged when it
  cuts the configured value). The telemetry persister now writes only what
  changed: the minutes since the previous flush, plus the exact (minute, ASN)
  and (minute, interface) rows a spread touched in older minutes, through
  `sqlite.BatchWriter`; a failed flush is retried on the next one. The 30-min
  detail tables (top IPs, ports, …) still book a record in its arrival
  bucket. The overview notes that the latest minutes can read low until long
  flows are exported.
- **Expired blackholes are now unblocked in CFM by the cleanup ticker.**
  `CleanupExpiredBlackholes` withdrew the BGP route and deleted the row but
  never told CFM. Only the in-memory TTL timer in `HandleBlackhole` did, and
  that timer is lost on restart and never existed for a blackhole whose
  expiry was set in the database. A blackhole reported to CFM as permanent
  (no TTL) therefore stayed blacklisted in CFM after BGP had dropped it. If
  CFM is unreachable at that moment the unblock is logged as failed and not
  retried.
- **`exclude_src_ips` and `exclude_dst_ips` now work.** Their `continue` only
  left the inner loop over the list, so a listed IP was never excluded.
- **Cloudflare edges are no longer blackholed.** A Cloudflare edge talks to many
  of our IPs on 80/443 on behalf of its visitors, so `web_slow_scan` matched
  it.
  - On 2026-11-27 there were 55 active blackholes on Cloudflare ranges (43 of
    them permanent), and 322 announces since 2026-11-14. They were also
    reported to CFM as blocks.
  - New protection feeds (`internal/protectfeed`, `protection_feeds:` config,
    on by default) fetch Cloudflare's published ranges every 24h, cache them
    on disk, and keep them on the protection list next to the exclusions.
    Blackholes those ranges now cover are withdrawn on the next protection
    tick and reported unblocked to CFM, with reason "protection feed
    cloudflare".
  - Guards ported from cfm's `scripts/build_trusted_proxies.py` keep the last
    good list when an answer is out of bounds.
  - Skipped-blackhole audit rows for feed-covered IPs are throttled to one per
    IP per `skip_event_interval` (24h).
  - Feed-covered IPs also skip a rule's `alert` action (`suppress_alerts`,
    default on).
  - A failed or refused refresh is retried after `retry_min` (5m), doubling
    up to `refresh`, so a first deploy whose fetch fails is not left
    unprotected for a day.
  - The answer bounds are config knobs. Duplicate feed names are rejected.
  - Status: `GET /detection/protection-feeds`.

### Changed
- **goauth updated to the audited release; Go 1.26 is now required.** The
  build host needs Go 1.26 or newer (the embedded SQLite driver moved from
  1.48 to 1.62 with it, for every argus database). What changes for users of
  the dashboard login:
  - `argus auth user passwd`, `deactivate` and `delete` end that user's open
    sessions within a few seconds. Before, a session stayed valid until it
    expired.
  - Login no longer reveals by response time whether a username exists, the
    per-username attempt limit ignores letter case, and oversized login
    requests are refused.
  - Session tokens are stored hashed in the auth database. Existing sessions
    survive the upgrade; going back to an older binary logs everyone out, and
    so does running `argus auth ...` from the new binary before the daemon is
    restarted on it.

### Security
- **A remote client could pass as loopback and skip authentication.** Behind
  nginx every request arrives from 127.0.0.1, and argus then took the client
  address from the FIRST `X-Forwarded-For` entry. The shipped nginx config
  appends to that header, so the first entry was whatever the client sent:
  `X-Forwarded-For: 127.0.0.1` (or any `allow_ips` address) made the request
  trusted with no token and no session, on every route including `/announce`
  and `/withdraw`. argus now reads only the last entry, the one nginx wrote.
  `etc/argus.nginx.conf` also overwrites the header with `$remote_addr`
  instead of appending. **Apply that nginx change on a deployed host too**: it
  closes the hole before the new binary is installed.
- **The login page followed any `next` value.** `/login?next=javascript:...`
  ran script on the argus origin after a successful login, and
  `next=//other.host` sent the user away. Only a path on the same site is
  followed now; anything else goes to `/dashboard`.

### Added
- **Mail egress page and baseline alerts.**
  - **New `/mail` page** (in the nav of every page). It shows:
    - senders with sparkline, ports, peak distinct destinations, first/last seen;
    - recent alerts;
    - a per-IP drill-down: distinct destinations and flows per bucket, top MXs
      and ASNs.
  - **Two baseline alerts per sender after every bucket:**
    - `new_sender`: a never-seen IP reaches `new_sender_min_dsts` distinct
      destinations. Off until the history is `learning_period` (7d) old.
    - `spike`: distinct destinations ≥ `spike_factor` × the sender's own p95
      over `baseline_window`, and never below `spike_min_dsts` (50).
      Critical at 4× the floor.
  - **Delivery:** each alert is logged, stored in the new `mail_egress_alerts`
    table (`retention.mail_egress_alerts`, 90d), and sent through the alerter
    dispatcher, so the configured contacts (Slack/Mattermost webhook, SMTP)
    receive it. Alert-only: nothing is blackholed.
  - **API:** `GET /mailwatch/alerts`.
  - **Config:** the `mailwatch.alerts:` section.
  - **No lost buckets under lock contention.** A bucket that cannot be
    written, for example because of `SQLITE_BUSY` during the ~40s stall after
    a restart, is kept and retried on the next flush. Up to 12 are kept
    (1h); older ones are dropped and logged.
- **Mail egress memory (`internal/mailwatch`).** argus now remembers outbound
  mail per sender. Every TCP flow from one of our addresses to a remote mail
  port (`mailwatch.ports`, default 25/465/587) is counted into 5-minute buckets
  (`mail_egress_buckets`): flows, bytes, distinct destination IPs and ASNs, and
  the top-N destinations. A per-sender row (`mail_egress_senders`) keeps first
  seen, last seen, totals and the busiest bucket ever.
  - Rules only see the last 60s (`flow_cache_max_window`). This history is
    what will power the mail egress page and the baseline alerts ("new sender",
    "far above its usual").
  - New API endpoints: `GET /mailwatch/senders?hours=` and
    `GET /mailwatch/ip?ip=&hours=`.
  - New config: the `mailwatch:` section (on by default) and two retentions,
    `retention.mail_egress` (30d) and `retention.mail_egress_senders` (365d,
    by last_seen). Both are pruned on the cleanup ticker.
  - Caps never fail silently. Past `max_dsts`, the bucket is marked `capped`.
    Past `max_senders`, the dropped flows are logged.
- **`smtp_egress_fanout` detection rule** (alert-only). It fires when one of our
  hosts sends to ≥30 distinct remote MXs on TCP/25 (≥40 flows) within 60s,
  which points to a compromised box or a customer VPS sending bulk mail. For
  now it only writes to `detections.log`. Per-IP mail history and a dashboard
  page are planned next.
- **More than one NetFlow exporter (second router).** A new config knob,
  `upstream_interfaces_by_exporter`, gives the upstream ifindexes per exporter
  IP. Direction tier 1 (the interface index) now looks up the list for the
  router that sent the flow, because ifindex 2 on one router is not ifindex 2
  on another. Exporters not listed there keep `upstream_interfaces`, so
  single-router setups are unchanged.
  - The exporter IP now travels with every flow
    (`fields.CUSTOM_EXPORTER_ADDR` → `FlowRecord.Exporter` → telemetry /
    flowstore / flowlog).
  - main builds one `flowdir.Classifier` and passes it to `telemetry.Init`,
    `flowstore.Init` and the batcher. Previously each built its own copy.
  - Known limitation: the per-interface charts still key on the ifindex
    alone, so two routers' same-numbered upstream ports are summed into a
    single series.
- **SQLite housekeeping (`storage:` config section).** Every
  `wal_checkpoint_interval` (default 5m) argus runs
  `PRAGMA wal_checkpoint(TRUNCATE)`. The PASSIVE autocheckpoint cannot reset
  the WAL under constant API reads, but this can. On the same tick argus runs
  `PRAGMA incremental_vacuum(incremental_vacuum_pages)` (default 2000), which
  takes effect once the file has been converted offline with
  `PRAGMA auto_vacuum=INCREMENTAL; VACUUM;` (see README). Until then argus logs
  a one-time reminder. Negative values disable either step.
- **Embedded read-only MCP server at `/mcp` (P2 of the IP-insights plan).** argus
  now speaks the Model Context Protocol (go-sdk v1.7.0 streamable HTTP, stateless
  + JSON) so an operator can query its flow telemetry from the same place they
  query the CFM fleet. Tools: `host_traffic`, `top_local_talkers`, `infoip`,
  `interfaces` (live SNMP), and `flow_search` (raw flow log, when enabled). It is
  gated by the existing `WithAuth` (bearer from `api.tokens`, or `allow_ips`) —
  the same credential a fleet gateway (cfm-web) already holds — and mirrors the
  CFM daemon's MCP so it is drop-in for cfm-web's `node_call` proxy (P3). New
  `internal/mcpserver` package; kill switch `api.mcp_enabled: false`.
- **"My Hosts" — per-local-host traffic view (P1 of the IP-insights plan).** A
  new page at `/hosts` and two IP-only endpoints answer the question a LibreNMS
  interface spike raises but can't itself answer: *what is one of MY hosts
  (a `my_prefixes` IP) sending/receiving, to whom, and on what port?*
  `GET /debug/host?ip=<local-ip>&hours=N` returns a 30-min in/out byte series
  plus the top remote peers / ASNs / ports / countries for that host;
  `GET /debug/hosts?hours=N` ranks our busiest local hosts. Backed by new
  `local_ip`-keyed queries over the existing 30-min detail (`flowstore_top_ips`,
  incl. the current day), plus an `idx_fstips_local` index. Results carry
  `partial: true` — they are derived from the per-ASN top-N detail (dominant
  peers/ports, not billing-grade totals). Motivating case: a POP3 mailbox sync
  that showed as an unexplained outbound spike (see
  `docs/ip-insights-and-traffic-anomaly-mcp.md`).
- **Design doc: IP insights, traffic-anomaly detection, and an argus MCP**
  (`docs/ip-insights-and-traffic-anomaly-mcp.md`). Plans per-local-host traffic
  attribution (the data is already captured — `flowstore_daily_ips` carries
  `local_ip`), a volume-anomaly layer, and a read-only MCP that mirrors the CFM
  daemon's go-sdk `/mcp` so it plugs into the `cfm-web` fleet proxy. Doc-only for
  now; grew out of a LibreNMS outbound spike that CFM cannot attribute (no
  interface byte counter). Also linked from ROADMAP Phase 5.
- **`make install`** drops the latest systemd unit and logrotate config into
  place (`/etc/systemd/system/argus.service` and `/etc/logrotate.d/argus`) and
  runs `systemctl daemon-reload` — the same paths on every systemd + logrotate
  distro (Debian, Ubuntu, RHEL clones). It removes a stale `argus-rotate`
  drop-in so logs aren't rotated twice, runs `restorecon` on RHEL/SELinux, and
  honours `DESTDIR`/`SYSTEMD_DIR`/`LOGROTATE_DIR`/`LOG_DIR` for staged packaging.
- **`risk_events` now has a hard row cap.** It was the one high-frequency
  detection table with only an age window (7d) and no count backstop — under a
  burst (a DDoS lighting up thousands of sources) rows could pile on faster than
  the age prune removed them, bloating `detections.sqlite`. New config knob
  `retention.risk_events_max_rows` (0 = default 1,000,000, negative = no cap)
  trims the table FIFO by id, mirroring `blackhole_events_max_rows`.

### Changed
- **Detection alerts are now incidents, not one block per second.** Rules
  re-evaluate every second over a sliding window, so a single scanner wrote the
  same alert block for as long as it stayed in the window. That added up to
  143k alerts and ~62 MB of `detections.log` a day. The `alert` action now logs
  an (rule, src) incident when it starts, then at most once per
  `detection.alert_cooldown` (default 10m) while it keeps matching, with an
  `Ongoing: N more matches` line. When the incident has been quiet for a
  cooldown, it closes with an `ENDED` line that carries the total match count
  and duration, so no match is lost. Detection counts, `blackhole_count` and
  the blackhole action still see every match. A negative value restores the
  old behaviour.
- **SQLite `-wal` file is now size-bounded** via `PRAGMA journal_size_limit`
  (64 MiB). WAL mode reuses WAL space after a checkpoint but never shrinks the
  file on its own, so a write burst — or a checkpoint pinned by a slow reader
  across the 8 DB connections — could leave a multi-GB `detections.sqlite-wal`
  on disk indefinitely. The WAL is now truncated back after each checkpoint.
  Note: this bounds future growth only; an already-bloated `detections.sqlite`
  is reclaimed with a one-time `VACUUM` (see README → Storage / disk).

### Fixed
- **Main SQLite file no longer write-locked for ~40s after a restart, or for
  ~10s every 30 minutes.** In those stalls every other writer (flowstore
  `flush5m`, bgpmon, `risk_events`, cleanup prunes, mailwatch) failed with
  `SQLITE_BUSY` and dropped its write. Causes and fixes:
  - **Telemetry ring persist after a restart.** The first flush, 5 minutes after
    a restart, rewrote the whole 24h ring (~1.3M ASN rows) in one transaction,
    although the ring had just been loaded from those same rows. It now writes
    only minutes from start-up on.
  - **30-min flowstore detail flush** (~50k top-IP rows plus breakdowns) now
    commits every `storage.write_batch_rows` rows instead of once.
  - **Daily rollup** no longer holds one write transaction for the whole day
    (~1 min). It streams the detail through a read snapshot and writes in
    batches; the done-marker is still written last, so a partial day is rolled
    again. It now runs in its own goroutine, so it no longer delays start-up or
    the flush tickers.
  - **Prunes** of the flowstore detail/daily tables and the telemetry minute
    buckets delete in batches instead of one `DELETE` of millions of rows.
  - **WAL checkpoint** runs PASSIVE first, so TRUNCATE has little left to copy
    while it holds the writer lock. It waits at most 250ms for readers instead
    of the 5s `busy_timeout`, and logs checkpoints slower than 1s.
  - **New knob** `storage.write_batch_rows` (default 5000; negative = old
    single-transaction behaviour).
- **Daily rollup failed every day since 2026-10-26** with
  `UNIQUE constraint failed: flowstore_daily_ips…`. The query grouped by
  `country`, which is not part of the table key, so an IP pair seen with two
  countries in one day (GeoIP update) produced two rows. Because the rollup
  failed, the detail prune was skipped too, and `flowstore_top_ips` grew past
  its 7-day retention. Rows are now grouped by the key and the country is
  `MAX(country)`. The first run after upgrading rolls the backlog and then
  prunes the extra detail in batches; on a large file this can take tens of
  minutes in the background.
- **Egress rules with `unique_dst_ips` could never match.** A check meant for
  ingress rules dropped every flow whose destination was not ours, which is
  every egress flow. `data_exfil_multi_dst` was silently dead because of it,
  and now evaluates as written.
- **`generic_scanner` blackholed customers for replies to our own connections.**
  When one of our servers opened hundreds of connections to a customer's
  application port, the customer's replies reached hundreds of our ephemeral
  ports. The rule counted these as a vertical scan. With TTL escalation this
  ended in a permanent blackhole: 79.129.12.159 in 2026-10. The rule now has
  `tcp_flags: SYN-ONLY`, the same fix `slow_vertical_any` got.
- **Adding a detection exclusion left an existing blackhole in place.** The
  exclusion only stopped *new* blackholes, so an IP that was already
  blackholed (permanently, after TTL escalation) stayed blocked. Startup
  restore also re-announced it. Example: 79.129.12.159 stayed blackholed from
  2026-10-22 to 2026-10-29 despite its exclusion. Adding or editing an
  exclusion now withdraws every stored blackhole it covers, and so does the
  protection list's 1-minute reload, which catches exclusions added outside
  the API. Each withdrawal removes the BGP route and the `blackholes` row,
  writes a `withdrawn/exclude` row to `blackhole_events`, and reports an
  unblock to CFM. `RestoreActiveBlackholes` skips protected prefixes.
- **All IPv4 NetFlow exporters shared one template cache.** The collector
  keyed templates by `binary.BigEndian.Uint32(remoteAddr.IP)`, which reads
  the first 4 bytes of the 16-byte IPv4-in-IPv6 form, and those are always 0.
  Two routers using the same template IDs would decode each other's flows with
  the wrong field layout. Keys now come from `ip.To4()`, and IPv6 exporters
  get an FNV hash.
- **`slow_vertical_any` flagged return traffic as a vertical scan.** Replies
  from Facebook/Google to our hosts' outbound connections hit many ephemeral
  ports of one host, and this rule matched them: AS32934 was the #4 "attacker"
  with ~15k alerts a day. The new `tcp_flags: SYN-ONLY` value matches SYN
  without ACK, and the rule now uses it. Return traffic always carries ACK.
- **Telemetry ring flush rewrote the whole 24h every 5 minutes.**
  `PersistRing` / `PersistASNRing` / `PersistIfaceRing` re-`INSERT OR REPLACE`d
  all 1440 minutes on every flush. For the ASN table that is about 1.5M row
  rewrites per tick (~430M per day) to keep ~1.5M real rows a day. This write
  amplification is what pushed `detections.sqlite` to 38 GB with a 12 GB WAL.
  Flows are bucketed by arrival minute, so the scheduler now keeps a watermark
  (the minute of the last successful flush) and writes only minutes at or
  after it. The first flush after startup still writes the whole ring.
- **`journal_size_limit` only reached one pooled connection.** It was set with
  `db.Exec` on an 8-connection pool. It is now in the DSN, so every connection
  truncates the WAL after a checkpoint.
- **Blackholes restored after a restart were not blackholes.**
  `RestoreActiveBlackholes` re-announced every unexpired prefix with no
  communities and the speaker's own next-hop, so the router never installed
  them as blackholes. In production, only 76 of the 813 prefixes argus was
  announcing were in effect after a restart. Because `HandleBlackhole` skips a
  prefix it is already announcing, a returning offender also stayed unblocked
  until the stale entry expired. The restore now runs after the detection rules
  load and announces each prefix with its rule's `blackhole_next_hop` /
  `blackhole_communities`. Both paths share one helper
  (`blackholeAnnounceParams`), and unknown rules such as `(api)` get the same
  defaults as a rule-driven blackhole, including `65001:666`.
- **Blackhole expiry ignored the stored time zone.** `expires_at` is written as
  RFC3339 with the local offset (`…T23:30:37+02:00`). Cleanup and restore
  compared that string to `datetime('now')` (UTC, with a space separator), so
  every row looked unexpired until the UTC date rolled over. Blackholes
  therefore outlived their TTL by up to a day, and the restore re-announced
  ones that had already expired. Both queries now compare `julianday()`
  instants.
- **Log rotation now actually frees disk.** `etc/logrotate.d/argus-rotate` only
  matched `/var/log/argus/*.log` and relied on a `postrotate` SIGUSR1 to make the
  process reopen — but argus never handled SIGUSR1 (only SIGTERM/SIGINT), so it
  kept writing to the rotated inode and space was never reclaimed (how
  `detections.log` reached 1.7 GB). It also missed argus's own logs, which are
  written relative to `WorkingDirectory=/opt/argus`. The config now covers both
  `/var/log/argus/*.log` and `/opt/argus/*.log` and uses `copytruncate`, which
  needs no reopen from either argus or systemd.
- **BGP Ranger now honours withdrawals.** The best-path watcher inserted every
  update into the cidranger trie but never removed anything — prefixes
  withdrawn from the internet stayed resolvable forever and their memory was
  never reclaimed, one of the slow RSS-growth sources on long uptimes.
  Withdrawn best paths now `Remove()` the prefix (and skip attribute decoding).
- **GeoIP per-IP caches are now bounded** (they previously grew one entry per
  distinct IP seen, no TTL, no cap — the main "6 GB becomes 16 GB over weeks"
  suspect). All four caches (ASN name/number, country, city) use a
  two-generation bounded map: worst-case ~2× `geoip.cache_max_entries` entries
  per cache, hot entries survive eviction flips. New config knob
  `geoip.cache_max_entries` (0 = default 250000, negative = unlimited — the old
  behavior).

### Changed
- `/debug/memstats` bgp census: `ranger_paths` (a churn counter that looked
  like a RIB size) split into `paths_processed` (updates processed since start)
  and `ranger_size` (actual trie entry count via `Ranger.Len()`).
- `etc/systemd/system/argus.service` documents an opt-in `GOMEMLIMIT` line:
  with default GOGC the Go heap ratchets to ~2× the live set, which doubles any
  real growth on a full-table BGP box; a soft memory limit keeps GC honest.

### Added
- **`argus debug` — one-shot diagnostic bundle** (modeled on cfm's `cfm debug`),
  for answering "why is argus at 12 GB RSS" without external tooling. Run on the
  server (loopback needs no token): captures the new `GET /debug/memstats`
  census, heap/allocs/goroutine profiles (binary `.pb.gz` for offline
  `go tool pprof` **and** symbolized text), optional CPU profile (`--cpu N`),
  the daemon's `/proc` status, and renders `summary.txt` with process RSS vs Go
  heap, **top allocation sites by in-use bytes** (parsed in-process from the
  symbolized heap profile, pprof-style sample un-scaling — no Go toolchain
  needed on the host), and a per-component element-count census. Bundles go to
  `debug-bundles/<UTC-timestamp>/`, pruned to the last 10 (`--keep`).
- **`GET /debug/memstats`** (IP-only): Go runtime memory stats + process
  RSS/VmSize + element counts of every long-lived in-memory structure — BGP
  cidranger RIB paths, rib-watcher prefixes/alt-paths, GeoIP per-IP caches
  (unbounded — prime leak suspects), PTR cache, telemetry rings/hosts/pairs,
  flowstore timeline/detail/meta accumulators, detection flow cache + anomaly
  windows + EWMA tracked IPs, flow-log queue depth and drop counter, alerter
  state. Implemented as nil-safe `DebugStats()` per package plus
  `api.RegisterDebugComponent` for instance-held components (detection engine,
  rib watcher) wired from `main.go`.
- **Phase 3 — Flow Explorer UI** (`/flows`, embedded page, linked from the global
  nav on every page). Two tabs:
  - *Flow Explorer* over the raw flow log: IP/src/dst/port/proto/direction filters,
    time-range chips (15m–7d), stacked in/out traffic-over-time chart, top-talkers
    chart with click-to-filter and direct value labels, results table with per-IP
    links, and client-side CSV export.
  - *Daily History* over the Tier-2 rollups: per-IP daily in/out bars and per-ASN
    stacked top-5-IPs+other daily chart. Deep-linkable (`/flows?hip=<ip>`,
    `/flows?asn=<n>`).
  Chart colors are deeper steps of the site accents, validated (CVD separation,
  contrast, lightness band) against the dark panel surface; series colors follow
  the entity, legends + hover tooltips throughout.
- **Phase 2 (Tier 2) — daily rollups** (`internal/flowstore/rollup.go`). Each
  complete day's 30-min detail is aggregated into `flowstore_daily_*` tables (top
  IPs/prefixes/ports/countries/proto per ASN, plus a per-IP daily total that
  survives even for IPs that never topped an ASN bucket) BEFORE the detail is
  pruned, and kept `daily_retention_days` (default 730 = 2 years, config knob).
  So per-ASN history degrades gracefully instead of vanishing at the 7-day detail
  cliff. Rollup runs at the 24h prune tick and on startup (downtime catch-up), is
  idempotent per complete day, and only rolls fully-ended days. Read via
  `GET /debug/rollup?ip=<ip>` (per-IP daily history) or `?asn=<n>&days=<n>` (ASN
  daily top-IPs). Tests cover aggregation, top-N cut, per-IP totals, idempotency,
  incomplete-day skipping, and retention pruning. UI wiring is Phase 3.
  Hardened after an independent pre-merge review: the detail prune is skipped
  when a rollup errors (so an un-rolled day's detail is never deleted); the scan
  window is decoupled from detail retention with a 60-day floor (catches downtime
  gaps) and an explicit `flowstore_rollup_done` marker (settled/empty days are
  rolled once, never re-scanned); a grace period lets the final detail bucket
  flush before a day is marked done; and the ASN daily query is bounded.

### Fixed
- **flowlog hardening** (from an independent review of the Tier-0 flow log):
  - Prune now measures **live data** (`page_count − freelist_count`), not total
    file size. The old math counted free pages left by earlier deletes as data,
    inflated bytes-per-row, and could delete ~99% of rows after a burst even when
    the live data already fit the cap. (regression test)
  - Shutdown: `Close()` now stops the writer and **waits for it to drain + flush**
    before closing the DB — no lost final batch, no "database is closed" on exit.
    The writer stops on `Close` (not the app context), so flows the batcher flushes
    during its own shutdown are still captured. (regression test)
  - Prune deletes in bounded chunks so one statement can't hold the write lock
    past `busy_timeout` and make the concurrent writer's insert fail.
  - Prune cadence 5m → 1m to bound overshoot between checks; `Stats()` errors are
    surfaced by `/debug/flowlog` instead of reporting an empty log; docs corrected
    so `max_gb: 0` = default (20) and **negative** = unbounded (per the Phase 1
    convention). Documented the remaining soft-cap limits in ROADMAP.

### Added
- **Phase 2 (Tier 0) — optional raw flow log** (`internal/flowlog`, off by default).
  When `flowlog.enabled: true`, every enriched flow (5-tuple + bytes/packets/ifaces/
  ASNs/direction) is appended to a dedicated `flows.sqlite` and pruned **by size**
  (`max_gb`, default 20) rather than age — the forensic store that answers "what did
  IP X do at 03:00?". Write path never blocks ingest (bounded channel + batched
  writer + drop-if-full, counted); its own WAL file so it never contends on the
  detection DB. Config section `flowlog:` (`enabled`, `db_path`, `max_gb`,
  `sample_rate`, `buffer_size`, `batch_size`) with the usual default semantics.
  Read it via `GET /debug/flowlog` (stats) / `?ip=…&since=…&proto=…&port=…&dir=…`
  (filtered flows, JSON, IP-only). Tests cover round-trip/query filters, sampling,
  the drop path, and size-bounding/stabilisation. A Flow Explorer UI comes in Phase 3.
- **Phase 1 — configurable retention & caps.** New config sections `flowstore:`,
  `telemetry:`, and `retention:` expose every aggregation cap and retention window
  that was previously hardcoded (flowstore top-N/track caps + detail retention,
  telemetry bucket retention — which was falsely advertised as configurable — and
  all cleanup-ticker retentions: detections, alert_events, snapshots, risk_events,
  blackhole_events). Unset values keep the exact historical defaults; negative
  values mean unlimited (caps) / keep forever (retentions). Documented in README
  and `etc/config.yaml.example`; first tests for `internal/config`.
- Flowstore's 5-min timeline tables now have their **own retention window**
  (`timeline_retention_days`, default 30d) independent of the 30-min detail tables
  (`retention_days`, default 7d) — the timeline is cheap and worth keeping longer.
- Startup log lines with the effective storage settings and the current SQLite
  footprint, so operators can size retention against disk.

### Fixed
- `detection.PurgeOldRiskEvents` with a non-positive max age now disables pruning
  instead of computing a future cutoff that would delete every row.

### Changed
- Flowstore's misleadingly-named "hourly" internals renamed to "detail"
  (`flushDetail`, `detailKey`, …) — the cadence has been 30 minutes for a long
  time. Table names on disk are unchanged; no migration needed.

## 2026-07

### Added
- `CLAUDE.md` (working rules for AI-assisted development), `ROADMAP.md`
  (plan, storage decision ADR-001: stay on SQLite, tiered-rollup strategy),
  and `CHANGELOG.md`. (#18)
- CI (`.github/workflows/ci.yml`): gofmt, `go vet`, `go build`, `go test`
  on push to `main` and all PRs. New `make` targets: `fmt`, `vet`, `test`,
  `check`, `lint`. (#20)
- First tests for `internal/detection`: `runDetection` rule matching + a regression
  test proving the ingest path (`AddFlow`) is not blocked while a detection action
  runs. (#21)
- `internal/flowdir`: shared flow direction classifier (3-tier: upstream interface →
  my-prefix match → NetFlow DIRECTION) with full test coverage. (#22)

### Changed
- Unbounded tables are now pruned on the 1-minute cleanup ticker: `detections`
  (by `last_seen`, 90d), `alert_events` (90d, cascades to `alert_deliveries`), and
  `snapshots` (period-aware — daily pruned at 400d; weekly/monthly/yearly/manual
  kept forever). New tests cover flowstore prune, snapshot period-aware prune, and
  blackhole TTL escalation. (#23)
- `detection` `slack` rule action no longer silently no-ops — it logs a one-time
  "not implemented" warning. Real Slack wiring stays in Phase 4 (Alerting v2). (#23)
- Direction classification unified: `telemetry.classifyDirection` and
  `flowstore.classifyInbound` — previously duplicated and hand-synced — now both
  delegate to `internal/flowdir`. The duplicated `isMyIP` prefix helper is unified
  there too. No behaviour change (the `inbound` result was already identical). (#22)
- Ran `gofmt -w` across the tree (62 files) and flipped the CI gofmt check from
  advisory to a hard `make fmt` gate — formatting is now enforced on every PR.
  No functional change. (#24)
- ROADMAP reorganized: Phase 4 "Detection & mitigation depth", Phase 5 "Visibility
  & business value", Phase 6 "Ops & platform"; BGP FlowSpec parked last, pending
  RouterOS support. (#19)

### Fixed
- **Detection engine no longer stalls flow ingest while acting.** `runDetection`
  held `e.mu` across the entire rule loop — including `HandleBlackhole` (BGP announce
  + PTR DNS + SQLite + CFM) — so a slow blackhole blocked `AddFlow` on the ingest hot
  path, precisely under attack. The lock is now held only to prune + snapshot the
  flow cache; rule evaluation and all actions run lock-free. (#21)
- `go vet` failure: `collectors.Netflow.Start` had a value receiver copying the
  struct's embedded `sync.Once`; changed to a pointer receiver. (#20)
- Renamed `internal/telemetry/peristence.go` → `persistence.go`. (#20)
- Removed the accidentally committed 39 MB `argus` build artifact from git tracking;
  expanded `.gitignore` to cover binaries, logs, and SQLite databases. (#18)

## 2026-06

### Added
- MFA: goauth encryption key wired through config (`auth.mfa_encryption_key`).

### Fixed
- `/blackhole-list` no longer times out under SQLite contention.

## 2026-05

### Added
- `blackhole_events` history table — full announce/withdraw/expire audit trail.
- Blackhole history API endpoints and a History tab on the detection page.

## 2026-04

Initial public development burst — most of the current system landed this month.

### Added
- BGP speaker (embedded GoBGP): full RIB ingestion over eBGP, blackhole
  announcements with communities, TTL escalation, restore-on-restart.
- Routewatch module (RouterOS REST API integration, path quality watching).
- Authentication: session auth with SQLite store, rate limiting, logout, optional
  separate session DB, auth CLI.
- flowstore: per-ASN aggregates persisted to SQLite — 5-min timeline plus 30-min
  detail tables (top IPs, prefixes, ports, protocols, countries, TCP flags),
  7-day retention, permanent per-ASN lifetime totals.
- Dedicated IP profile page (`ip.html`) with blackhole/detection history, linked
  from all telemetry UIs; `ip_profile` enrichment cache table.
- ASN profile endpoint + page with flowstore/BGP fallback and external ASN
  intelligence enrichment layer (SWR cache, provider circuit breakers).
- Reusable ASN/IP nav search across static pages (`nav-search.js`).
- Risk API; detection & dashboard page refactors.

### Fixed
- infoip AS-path hop enrichment (with regression tests).
- IPv6 blackhole history prefix matching.
- ASN profile degrades gracefully when the flow DB is unavailable.
