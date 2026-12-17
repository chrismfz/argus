# CLAUDE.md — working rules for AI-assisted development on argus

Guidance for Claude (and any other agent/contributor) working in this repository.
Read this before touching code. See `ROADMAP.md` for direction and `CHANGELOG.md` for history.

## What argus is

Real-time NetFlow/IPFIX enrichment, detection, and BGP mitigation engine for a small AS,
written in Go. It was built to replace a pmacctd+Grafana / ELK+Elastiflow / ClickHouse
stack with **one self-contained binary**.

**The prime directive: no external runtime dependencies.** No MariaDB, no ClickHouse,
no Redis, no Grafana, no Node build step. Storage is SQLite (embedded), the UI is
static HTML embedded in the binary, BGP is embedded GoBGP. Any change that adds an
external service a user must install/operate breaks the reason this project exists.
If more storage capability is ever needed, prefer embedded options (better SQLite
usage, tiered rollups, size-capped archives) over external daemons — see
`ROADMAP.md` § Storage decision.

## Build, run, test

```bash
make build          # → bin/argus (version ldflags)
make run            # build + run with etc/config.yaml
go vet ./...        # keep clean
go test ./...       # keep green (coverage is thin — add tests as you touch code)
go build ./...      # quick compile check
```

- Go ≥ 1.26, single module `argus`. No CI yet (planned — see ROADMAP Phase 0).
- Never commit build artifacts. `bin/`, the root `argus` binary, `*.log`, `*.db`,
  `*.sqlite*`, `blackholes.txt` are gitignored — keep it that way.
- Runtime deployment target is `/opt/argus` with systemd (`etc/systemd/system/argus.service`).

## Architecture map

```
cmd/argus/            entrypoint + auth CLI
internal/collectors/  NetFlow v9 / IPFIX UDP listener (port 2055)
internal/flow/        FlowRecord type + batcher → fans out to consumers
internal/enrich/      GeoIP (MaxMind), rDNS/PTR, SNMP iface names, ASN intel
internal/bgp/         embedded GoBGP speaker: receives full RIB, announces blackholes
internal/bgpstate/    RIB state + AS-path lookups        internal/rib/  RIB watcher
internal/flowdir/     shared inbound/outbound direction classifier (used by ↓)
internal/flowspread/  spreads a flow record's bytes over the minutes it covered
internal/telemetry/   in-memory 1440-min ring buffers + snapshots → SQLite
internal/flowstore/   per-ASN aggregates → SQLite (5-min timeline, 30-min detail tables)
internal/flowlog/     optional raw 5-tuple flow log → dedicated flows.sqlite (size-capped)
internal/mailwatch/   per-IP outbound mail memory + baseline alerts (/mail page)
internal/protectfeed/ CDN edge ranges (Cloudflare) fetched → detection protection list
internal/detection/   rules engine + anomaly ML (iForest/HBOS/eHBOS) + EWMA memory layer
internal/alerter/     alert contacts/events + smtp/slack/log backends
internal/api/         HTTP API (:9600) + embedded dashboard (internal/api/static/*.html)
internal/sqlite/      detection-side schema           internal/config/  YAML config
internal/pathfinder/, internal/routeros/, internal/bgpmon/  path/route quality tooling
```

Flow of data: collector → enrichment → (telemetry aggregator | flowstore | detection
engine) → SQLite + dashboard + BGP blackhole actions.

## Conventions and rules

1. **Don't lose information silently.** The aggregation pipeline already discards a
   lot (top-N caps, 7-day retention). When you add a limit, cap, or prune, make it a
   config knob with the current value as default, and document it in README + CHANGELOG.
2. **Config over constants.** New thresholds, paths, intervals, and retention windows
   go in `internal/config` + `etc/config.yaml.example`, not hardcoded.
3. **Update `CHANGELOG.md`** (Unreleased section) in every PR that changes behavior.
4. **Hot paths must not block.** `flow.Batcher` fan-out, `flowstore.Accumulate`, and
   `detection.Engine.AddFlow` are on the ingest path. No network I/O, no DNS, no
   synchronous SQLite writes while holding their locks. `detection.runDetection`
   now holds `e.mu` only to prune + snapshot the flow cache, then evaluates rules
   and runs actions (BGP/DNS/SQLite/CFM) lock-free — keep it that way.
5. **SQLite discipline.** WAL mode, batched transactions on tickers (existing pattern
   in `flowstore/persist.go`), `busy_timeout`, and prune every table you create —
   unbounded tables are bugs. Prune functions live behind the 1-minute cleanup ticker
   in `cmd/argus/main.go` with retentions from the `retention:` config section
   (`config.RetentionConfig`). Convention: unset/0 = default, negative = keep
   forever / unlimited — new knobs must honour the same semantics.
   Bulk writes/deletes (anything that can touch more than a few thousand rows)
   go through `sqlite.BatchWriter` / `sqlite.DeleteBatched` with
   `storage.write_batch_rows`: SQLite has one write lock, and a long transaction
   makes every other writer fail with `SQLITE_BUSY` after the 5s busy_timeout.
6. **UI pages are self-contained HTML** in `internal/api/static/`, embedded via
   `embed.go`. No frameworks, no build step. Shared bits go in small plain JS/CSS files
   (like `nav-search.js`). Match the existing dark dashboard style.
7. **Direction classification is sacred.** The 3-tier logic (upstream iface index →
   my_prefixes match → FlowDirection field) now lives in one place —
   `internal/flowdir` — and both `telemetry.classifyDirection` and
   `flowstore.classifyInbound` delegate to it. Change the behaviour there, with tests
   (`flowdir_test.go`); never re-inline a second copy.
8. **Safety around blackholing.** Anything that announces BGP routes must respect the
   protection list (`etc/exclude.detections.conf`, plus argus' own addresses via
   `self_protection` — see `detection/self_protection.go`), TTL escalation, and write to
   `blackhole_events`. Never widen a blackhole beyond /32 (v4) / /128 (v6) without an
   explicit, reviewed feature.
9. **Secrets.** Never commit real tokens, SNMP communities, or passwords — examples use
   obvious placeholders. Alerter currently stores SMTP/Slack creds plaintext in SQLite;
   don't extend that pattern to new backends (encrypt like the auth TOTP secrets).
10. **Greek in comments is fine**, English preferred for new code and all docs.

## Known gotchas (verified, as of 2026-07)

- flowstore's detail tables flush every **30 minutes** (1800s buckets). They were
  historically called "hourly"; Go identifiers now say "detail" but the on-disk
  table names (`flowstore_top_ips` etc.) keep their original names.
- flowstore flushes run on bucket boundaries, write only buckets that have
  ended, and every flowstore write is an additive upsert (a bucket can still
  be written more than once: restarts, and flows spread back by
  `internal/flowspread`). Telemetry persists only changed rows
  (`telemetry/persist_changes.go`: whole minutes since the last flush +
  dirty (minute, key) rows behind it). Never go back to
  `INSERT OR REPLACE` there — unaligned flushes replacing each other kept only
  25–45% of the bytes until 2026-12.
- Flow records are booked over their duration (`internal/flowspread`), not
  in the export minute, in telemetry and the flowstore timeline. Anything new
  that buckets bytes by time should do the same.
- `detection` `slack` rule action is not implemented — it logs a one-time "not
  implemented" warning (real wiring is ROADMAP Phase 4, Alerting v2).
- Test coverage is growing but still thin: `internal/api`, `internal/config`,
  `internal/detection`, `internal/flowdir`, `internal/flowstore`,
  `internal/telemetry` have tests; enrich, bgp, collectors cores are still
  untested — add tests when you touch them.
- Package-level singletons everywhere (`flowstore.Global`, `telemetry.Global`,
  `enrich.Global`, `config.AppConfig`, API package globals). Prefer passing deps;
  don't add new globals.
