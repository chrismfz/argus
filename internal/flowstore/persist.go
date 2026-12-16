package flowstore

import (
	"database/sql"
	"log"
	"sort"
	"time"

	"argus/internal/sqlite"
)

// ── Schema ────────────────────────────────────────────────────────────────────

func initSchema(db *sql.DB) error {
	_, err := db.Exec(`
	-- 5-min resolution traffic timeline per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_timeline (
		ts       INTEGER NOT NULL,
		asn      INTEGER NOT NULL,
		asn_name TEXT    NOT NULL DEFAULT '',
		dir      TEXT    NOT NULL,
		bytes    INTEGER NOT NULL DEFAULT 0,
		packets  INTEGER NOT NULL DEFAULT 0,
		flows    INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir)
	);
	CREATE INDEX IF NOT EXISTS idx_fstl_asn ON flowstore_timeline(asn, ts DESC);

	-- Per-upstream-interface byte split within the timeline (same 5-min windows).
	CREATE TABLE IF NOT EXISTS flowstore_timeline_iface (
		ts    INTEGER NOT NULL,
		asn   INTEGER NOT NULL,
		dir   TEXT    NOT NULL,
		iface TEXT    NOT NULL,
		bytes INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, iface)
	);
	CREATE INDEX IF NOT EXISTS idx_fstli_asn ON flowstore_timeline_iface(asn, ts DESC);

	-- Hourly top-50 IP pairs per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_top_ips (
		ts       INTEGER NOT NULL,
		asn      INTEGER NOT NULL,
		dir      TEXT    NOT NULL,
		peer_ip  TEXT    NOT NULL,
		local_ip TEXT    NOT NULL,
		proto    INTEGER NOT NULL,
		dst_port INTEGER NOT NULL,
		country  TEXT    NOT NULL DEFAULT '',
		bytes    INTEGER NOT NULL DEFAULT 0,
		packets  INTEGER NOT NULL DEFAULT 0,
		flows    INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, peer_ip, local_ip, proto, dst_port)
	);
	CREATE INDEX IF NOT EXISTS idx_fstips_asn ON flowstore_top_ips(asn, ts DESC);
	-- Per-local-host lookups (the "My Hosts" per-IP traffic view). Keyed on
	-- local_ip so "what is 84.54.49.202 sending, to whom" doesn't table-scan.
	CREATE INDEX IF NOT EXISTS idx_fstips_local ON flowstore_top_ips(local_ip, ts DESC);
	-- ts-leading index for the "busiest local hosts" query, which ranges on ts
	-- and GROUP BYs local_ip (neither local_ip- nor asn-leading index serves it).
	-- Cheap: flowstore_top_ips is written in 30-min batches, not per-flow.
	CREATE INDEX IF NOT EXISTS idx_fstips_ts ON flowstore_top_ips(ts);

	-- Hourly top-20 BGP prefixes per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_top_prefixes (
		ts      INTEGER NOT NULL,
		asn     INTEGER NOT NULL,
		dir     TEXT    NOT NULL,
		prefix  TEXT    NOT NULL,
		bytes   INTEGER NOT NULL DEFAULT 0,
		packets INTEGER NOT NULL DEFAULT 0,
		flows   INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, prefix)
	);
	CREATE INDEX IF NOT EXISTS idx_fspfx_asn ON flowstore_top_prefixes(asn, ts DESC);

	-- Hourly protocol breakdown per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_proto (
		ts      INTEGER NOT NULL,
		asn     INTEGER NOT NULL,
		dir     TEXT    NOT NULL,
		proto   INTEGER NOT NULL,
		bytes   INTEGER NOT NULL DEFAULT 0,
		packets INTEGER NOT NULL DEFAULT 0,
		flows   INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, proto)
	);
	CREATE INDEX IF NOT EXISTS idx_fsproto_asn ON flowstore_proto(asn, ts DESC);

	-- Hourly country breakdown per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_country (
		ts      INTEGER NOT NULL,
		asn     INTEGER NOT NULL,
		dir     TEXT    NOT NULL,
		country TEXT    NOT NULL,
		bytes   INTEGER NOT NULL DEFAULT 0,
		packets INTEGER NOT NULL DEFAULT 0,
		flows   INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, country)
	);
	CREATE INDEX IF NOT EXISTS idx_fscountry_asn ON flowstore_country(asn, ts DESC);

	-- Hourly top-10 destination ports per ASN + direction.
	CREATE TABLE IF NOT EXISTS flowstore_ports (
		ts       INTEGER NOT NULL,
		asn      INTEGER NOT NULL,
		dir      TEXT    NOT NULL,
		dst_port INTEGER NOT NULL,
		bytes    INTEGER NOT NULL DEFAULT 0,
		packets  INTEGER NOT NULL DEFAULT 0,
		flows    INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir, dst_port)
	);
	CREATE INDEX IF NOT EXISTS idx_fsports_asn ON flowstore_ports(asn, ts DESC);

	-- Hourly TCP flag counters per ASN + direction (TCP flows only).
	CREATE TABLE IF NOT EXISTS flowstore_tcp_flags (
		ts        INTEGER NOT NULL,
		asn       INTEGER NOT NULL,
		dir       TEXT    NOT NULL,
		tcp_flows INTEGER NOT NULL DEFAULT 0,
		syn_count INTEGER NOT NULL DEFAULT 0,
		ack_count INTEGER NOT NULL DEFAULT 0,
		rst_count INTEGER NOT NULL DEFAULT 0,
		fin_count INTEGER NOT NULL DEFAULT 0,
		psh_count INTEGER NOT NULL DEFAULT 0,
		urg_count INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (ts, asn, dir)
	);
	CREATE INDEX IF NOT EXISTS idx_fsflags_asn ON flowstore_tcp_flags(asn, ts DESC);

	-- Permanent per-ASN metadata (first seen, last seen, lifetime bytes).
	CREATE TABLE IF NOT EXISTS flowstore_asn_meta (
		asn        INTEGER PRIMARY KEY,
		asn_name   TEXT    NOT NULL DEFAULT '',
		first_seen INTEGER NOT NULL DEFAULT 0,
		last_seen  INTEGER NOT NULL DEFAULT 0,
		total_in   INTEGER NOT NULL DEFAULT 0,
		total_out  INTEGER NOT NULL DEFAULT 0
	);
	`)
	return err
}

// ── flush5m ───────────────────────────────────────────────────────────────────

// flush5m writes the 5-min timeline buckets that have closed (the current
// one stays in memory until its own flush) and the ASN meta deltas. Called on
// each 5-min boundary. The timeline goes through sqlite.BatchWriter in
// storage.write_batch_rows transactions; a failed batch loses its own rows
// (logged), as a failed single transaction used to lose them all.
func (s *Store) flush5m() error {
	cutoff := time.Now().Unix() - 300 // buckets with ts <= cutoff have ended
	s.mu.Lock()
	tl := make(map[tlKey]*tlVal)
	for k, v := range s.tl {
		if k.ts <= cutoff {
			tl[k] = v
			delete(s.tl, k)
		}
	}
	deltas := s.drainMetaDeltas()
	s.mu.Unlock()

	if len(tl) == 0 && len(deltas) == 0 {
		return nil
	}

	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	tlW := sqlite.NewBatchWriter(s.db, `
		INSERT INTO flowstore_timeline
			(ts, asn, asn_name, dir, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir) DO UPDATE SET
			asn_name = CASE WHEN excluded.asn_name != '' THEN excluded.asn_name ELSE asn_name END,
			bytes    = bytes   + excluded.bytes,
			packets  = packets + excluded.packets,
			flows    = flows   + excluded.flows
	`, s.limits.WriteBatchRows)
	ifW := sqlite.NewBatchWriter(s.db, `
		INSERT INTO flowstore_timeline_iface
			(ts, asn, dir, iface, bytes)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, iface) DO UPDATE SET
			bytes = bytes + excluded.bytes
	`, s.limits.WriteBatchRows)
	for k, v := range tl {
		keep(tlW.Add(k.ts, k.asn, v.asnName, k.dir, v.bytes, v.packets, v.flows))
		for iface, b := range v.ifaces {
			keep(ifW.Add(k.ts, k.asn, k.dir, iface, b))
		}
	}
	keep(tlW.Flush())
	keep(ifW.Flush())
	if firstErr != nil {
		log.Printf("[flowstore] flush5m timeline: %v", firstErr)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// ASN meta — upsert with delta bytes using SQLite's ON CONFLICT.
	metaStmt, err := tx.Prepare(`
		INSERT INTO flowstore_asn_meta
			(asn, asn_name, first_seen, last_seen, total_in, total_out)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(asn) DO UPDATE SET
			asn_name   = CASE WHEN excluded.asn_name != '' THEN excluded.asn_name
			                  ELSE asn_name END,
			first_seen = CASE WHEN first_seen = 0
			                  THEN excluded.first_seen
			                  ELSE MIN(first_seen, excluded.first_seen) END,
			last_seen  = MAX(last_seen, excluded.last_seen),
			total_in   = total_in  + excluded.total_in,
			total_out  = total_out + excluded.total_out
	`)
	if err != nil {
		return err
	}
	defer metaStmt.Close()

	for asn, d := range deltas {
		if _, err := metaStmt.Exec(
			asn, d.asnName, d.firstSeen, d.lastSeen, d.deltaIn, d.deltaOut,
		); err != nil {
			log.Printf("[flowstore] flush5m meta row: %v", err)
		}
	}

	return tx.Commit()
}

// drainMetaDeltas snapshots pending byte deltas from s.meta and resets them.
// Must be called with s.mu held.
func (s *Store) drainMetaDeltas() map[uint32]metaDelta {
	if len(s.meta) == 0 {
		return nil
	}
	out := make(map[uint32]metaDelta, len(s.meta))
	for asn, m := range s.meta {
		if m.pendingIn == 0 && m.pendingOut == 0 {
			continue
		}
		out[asn] = metaDelta{
			asnName:   m.asnName,
			firstSeen: m.firstSeen,
			lastSeen:  m.lastSeen,
			deltaIn:   m.pendingIn,
			deltaOut:  m.pendingOut,
		}
		m.pendingIn = 0
		m.pendingOut = 0
	}
	return out
}

// ── flushDetail ───────────────────────────────────────────────────────────────

// flushDetail writes the 30-min detail buckets that have closed (top-N per
// table) and keeps the current one in memory, so each bucket is normally
// written once and its top-N caps hold. Called on each 30-min boundary.
func (s *Store) flushDetail() error {
	cutoff := time.Now().Unix() - 1800 // buckets with ts <= cutoff have ended
	s.mu.Lock()
	details := make(map[detailKey]*detailAccum)
	for k, v := range s.details {
		if k.ts <= cutoff {
			details[k] = v
			delete(s.details, k)
		}
	}
	s.mu.Unlock()

	if len(details) == 0 {
		return nil
	}

	// Commit every ~WriteBatchRows rows rather than once for the whole flush:
	// one 30-min flush is ~50k top-IP rows plus the other breakdowns, all into
	// tables with several indexes, and a single transaction held the write
	// lock for ~10s (the SQLITE_BUSY bursts every :28/:58). A failed batch
	// only loses its own keys, not the whole flush.
	batch := s.limits.WriteBatchRows
	var tx *sql.Tx
	pending := 0
	commit := func() error {
		if tx == nil {
			return nil
		}
		err := tx.Commit()
		tx, pending = nil, 0
		return err
	}
	defer func() {
		if tx != nil {
			tx.Rollback() //nolint:errcheck
		}
	}()
	var firstErr error

	for hk, ha := range details {
		if tx == nil {
			var err error
			if tx, err = s.db.Begin(); err != nil {
				return err
			}
		}
		if err := writeTopIPs(tx, hk, ha, s.limits.TopIPs); err != nil {
			log.Printf("[flowstore] flushDetail ips asn=%d: %v", hk.asn, err)
		}
		if err := writeTopPrefixes(tx, hk, ha, s.limits.TopPrefixes); err != nil {
			log.Printf("[flowstore] flushDetail pfx asn=%d: %v", hk.asn, err)
		}
		if err := writeProto(tx, hk, ha); err != nil {
			log.Printf("[flowstore] flushDetail proto asn=%d: %v", hk.asn, err)
		}
		if err := writeCountry(tx, hk, ha); err != nil {
			log.Printf("[flowstore] flushDetail country asn=%d: %v", hk.asn, err)
		}
		if err := writePorts(tx, hk, ha, s.limits.TopPorts); err != nil {
			log.Printf("[flowstore] flushDetail ports asn=%d: %v", hk.asn, err)
		}
		if err := writeTCPFlags(tx, hk, ha); err != nil {
			log.Printf("[flowstore] flushDetail flags asn=%d: %v", hk.asn, err)
		}
		pending += ha.estimatedRows(s.limits)
		if batch > 0 && pending >= batch {
			if err := commit(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}

	if err := commit(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// estimatedRows is how many detail rows flushDetail writes for one key.
func (ha *detailAccum) estimatedRows(l Settings) int {
	capped := func(n, limit int) int {
		if limit >= 0 && n > limit {
			return limit
		}
		return n
	}
	return capped(len(ha.ips), l.TopIPs) + capped(len(ha.pfx), l.TopPrefixes) +
		capped(len(ha.ports), l.TopPorts) + len(ha.proto) + len(ha.country) + 1
}

// ── Per-table writers ─────────────────────────────────────────────────────────

type ipEntry struct {
	k ipKey
	v *ipCounter
}

func writeTopIPs(tx *sql.Tx, hk detailKey, ha *detailAccum, limit int) error {
	if len(ha.ips) == 0 {
		return nil
	}
	entries := make([]ipEntry, 0, len(ha.ips))
	for k, v := range ha.ips {
		entries = append(entries, ipEntry{k, v})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].v.bytes > entries[j].v.bytes
	})
	if limit >= 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	stmt, err := tx.Prepare(`
		INSERT INTO flowstore_top_ips
			(ts, asn, dir, peer_ip, local_ip, proto, dst_port, country, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, peer_ip, local_ip, proto, dst_port) DO UPDATE SET
			country = CASE WHEN excluded.country != '' THEN excluded.country ELSE country END,
			bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + excluded.flows
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.Exec(
			hk.ts, hk.asn, hk.dir,
			e.k.peerIP, e.k.localIP, e.k.proto, e.k.dstPort,
			e.v.country,
			e.v.bytes, e.v.packets, e.v.flows,
		); err != nil {
			return err
		}
	}
	return nil
}

type pfxEntry struct {
	pfx string
	c   *counter
}

func writeTopPrefixes(tx *sql.Tx, hk detailKey, ha *detailAccum, limit int) error {
	if len(ha.pfx) == 0 {
		return nil
	}
	entries := make([]pfxEntry, 0, len(ha.pfx))
	for pfx, c := range ha.pfx {
		entries = append(entries, pfxEntry{pfx, c})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].c.bytes > entries[j].c.bytes
	})
	if limit >= 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	stmt, err := tx.Prepare(`
		INSERT INTO flowstore_top_prefixes
			(ts, asn, dir, prefix, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, prefix) DO UPDATE SET
			bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + excluded.flows
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.Exec(
			hk.ts, hk.asn, hk.dir,
			e.pfx, e.c.bytes, e.c.packets, e.c.flows,
		); err != nil {
			return err
		}
	}
	return nil
}

func writeProto(tx *sql.Tx, hk detailKey, ha *detailAccum) error {
	if len(ha.proto) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(`
		INSERT INTO flowstore_proto
			(ts, asn, dir, proto, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, proto) DO UPDATE SET
			bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + excluded.flows
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for proto, c := range ha.proto {
		if _, err := stmt.Exec(
			hk.ts, hk.asn, hk.dir,
			proto, c.bytes, c.packets, c.flows,
		); err != nil {
			return err
		}
	}
	return nil
}

func writeCountry(tx *sql.Tx, hk detailKey, ha *detailAccum) error {
	if len(ha.country) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(`
		INSERT INTO flowstore_country
			(ts, asn, dir, country, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, country) DO UPDATE SET
			bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + excluded.flows
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for country, c := range ha.country {
		if _, err := stmt.Exec(
			hk.ts, hk.asn, hk.dir,
			country, c.bytes, c.packets, c.flows,
		); err != nil {
			return err
		}
	}
	return nil
}

type portEntry struct {
	port uint16
	c    *counter
}

func writePorts(tx *sql.Tx, hk detailKey, ha *detailAccum, limit int) error {
	if len(ha.ports) == 0 {
		return nil
	}
	entries := make([]portEntry, 0, len(ha.ports))
	for port, c := range ha.ports {
		entries = append(entries, portEntry{port, c})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].c.bytes > entries[j].c.bytes
	})
	if limit >= 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	stmt, err := tx.Prepare(`
		INSERT INTO flowstore_ports
			(ts, asn, dir, dst_port, bytes, packets, flows)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir, dst_port) DO UPDATE SET
			bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + excluded.flows
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.Exec(
			hk.ts, hk.asn, hk.dir,
			e.port, e.c.bytes, e.c.packets, e.c.flows,
		); err != nil {
			return err
		}
	}
	return nil
}

func writeTCPFlags(tx *sql.Tx, hk detailKey, ha *detailAccum) error {
	if ha.tcpFlows == 0 {
		return nil
	}
	_, err := tx.Exec(`
		INSERT INTO flowstore_tcp_flags
			(ts, asn, dir, tcp_flows, syn_count, ack_count, rst_count, fin_count, psh_count, urg_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, asn, dir) DO UPDATE SET
			tcp_flows = tcp_flows + excluded.tcp_flows,
			syn_count = syn_count + excluded.syn_count,
			ack_count = ack_count + excluded.ack_count,
			rst_count = rst_count + excluded.rst_count,
			fin_count = fin_count + excluded.fin_count,
			psh_count = psh_count + excluded.psh_count,
			urg_count = urg_count + excluded.urg_count
	`,
		hk.ts, hk.asn, hk.dir,
		ha.tcpFlows,
		ha.synCount, ha.ackCount, ha.rstCount,
		ha.finCount, ha.pshCount, ha.urgCount,
	)
	return err
}

// ── Prune ─────────────────────────────────────────────────────────────────────

// prune deletes old rows from the time-series tables. The 5-min timeline
// tables and the 30-min detail tables have independent retention windows
// (timeline is cheap — keep it longer). Negative retention = keep forever.
// flowstore_asn_meta is intentionally never pruned.
func (s *Store) prune() error {
	s.pruneTimeline()
	s.pruneDetail()
	return nil
}

// pruneTimeline prunes the 5-min timeline tables (timeline_retention_days).
// flowstore_timeline_iface must be rolled by rollupASNIface first.
func (s *Store) pruneTimeline() {
	s.pruneTables(s.limits.TimelineRetentionDays, []string{
		"flowstore_timeline",
		"flowstore_timeline_iface",
	})
}

// pruneDetail prunes the 30-min detail tables (retention_days); they must be
// rolled by rollupDaily first.
func (s *Store) pruneDetail() {
	s.pruneTables(s.limits.RetentionDays, []string{
		"flowstore_top_ips",
		"flowstore_top_prefixes",
		"flowstore_proto",
		"flowstore_country",
		"flowstore_ports",
		"flowstore_tcp_flags",
	})
}

func (s *Store) pruneTables(retentionDays int, tables []string) {
	if retentionDays < 0 {
		return
	}
	cutoff := time.Now().Unix() - int64(retentionDays)*86400
	for _, t := range tables {
		// Batched: a day of flowstore_top_ips is ~2.5M rows, and one DELETE
		// over several days held the write lock for minutes.
		if _, err := sqlite.DeleteBatched(s.db, t, "ts < ?", s.limits.WriteBatchRows, cutoff); err != nil {
			log.Printf("[flowstore] prune %s: %v", t, err)
		}
	}
}

// ── Warmup ────────────────────────────────────────────────────────────────────

// warmupMeta loads flowstore_asn_meta into the in-memory meta map on startup.
func (s *Store) warmupMeta() error {
	rows, err := s.db.Query(`
		SELECT asn, asn_name, first_seen, last_seen
		FROM flowstore_asn_meta
	`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var asn uint32
		var name string
		var first, last int64
		if err := rows.Scan(&asn, &name, &first, &last); err != nil {
			continue
		}
		s.meta[asn] = &metaAccum{
			asnName:   name,
			firstSeen: first,
			lastSeen:  last,
		}
	}
	return rows.Err()
}
