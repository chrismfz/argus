// Package flowstore accumulates per-ASN flow metrics in memory and
// periodically flushes them to SQLite. Two flush cadences:
//
//   - Every 5 minutes  → flowstore_timeline     (bytes/packets/flows + iface split)
//   - Every 30 minutes → the "detail" tables, aligned to 1800s buckets:
//     flowstore_top_ips,
//     flowstore_top_prefixes,
//     flowstore_proto,
//     flowstore_country,
//     flowstore_ports,
//     flowstore_tcp_flags
//
// (The detail tables were historically called "hourly" — the cadence has been
// 30 minutes for a long time; identifiers now say "detail" to stop the lie.)
//
// A permanent flowstore_asn_meta table tracks first/last seen and lifetime
// byte totals for every ASN encountered. Caps and retention windows come from
// Settings (wired from the `flowstore:` config section).
package flowstore

import (
	"database/sql"
	"log"
	"net"
	"sync"
	"time"

	"argus/internal/enrich"
	"argus/internal/flowdir"
	"argus/internal/flowspread"
	"argus/internal/sqlite"
	"github.com/yl2chen/cidranger"
)

// FlowEvent carries the fields flowstore needs from an enriched FlowRecord.
// Defined here (not in the flow package) to avoid an import cycle.
// batcher.go maps *flow.FlowRecord → flowstore.FlowEvent before calling Accumulate.
type FlowEvent struct {
	FlowDirection       uint8
	Exporter            string // IP of the exporting router ("" = unknown)
	SrcHost             string
	DstHost             string
	PeerSrcAS           uint32
	PeerSrcASName       string
	PeerDstAS           uint32
	PeerDstASName       string
	InputInterface      uint32
	OutputInterface     uint32
	InputInterfaceName  string
	OutputInterfaceName string
	Proto               uint8
	TCPFlags            uint8
	SrcPort             uint16
	DstPort             uint16
	Bytes               uint64
	Packets             uint64
	// DurSec is how long the record covered (router end − start); the 5-min
	// timeline spreads its bytes over that span ending at arrival.
	DurSec int64
}

// Global is the package-level Store singleton, initialised by Init.
var Global *Store

// ── Settings ──────────────────────────────────────────────────────────────────

// Settings carries the aggregation caps and retention windows, wired from
// config (config.FlowstoreConfig). Zero values are normalised to the defaults
// below; negative values mean "unlimited" (caps) or "keep forever" (retentions).
type Settings struct {
	RetentionDays         int // days to keep the detail tables (top IPs/prefixes/ports/…)
	TimelineRetentionDays int // days to keep the 5-min timeline tables
	DailyRetentionDays    int // days to keep the Tier-2 daily rollups (default 730 = 2y)
	TopIPs                int // IP pairs written per (bucket, asn, dir)
	TopPrefixes           int
	TopPorts              int
	MaxTrackedIPs         int // unique IP pairs tracked in RAM per bucket
	MaxTrackedPrefixes    int
	MaxTrackedPorts       int
	// DailyASNIfaceMinShare folds, per rolled day, every (ASN, dir, iface) row
	// carrying less than this fraction of the day's total bytes into one
	// "others" row per (dir, iface) in flowstore_daily_asn_iface. Totals stay
	// exact; only the tail ASNs' identities are dropped. 0 = default (1e-6),
	// negative = keep every ASN.
	DailyASNIfaceMinShare float64
	// Rows per write transaction for the detail flush, the daily rollup and
	// the prunes (storage.write_batch_rows). Negative = unbatched.
	WriteBatchRows int
	// SpreadMaxMinutes is ingest.spread_max_minutes: how far back a record's
	// bytes are spread over the 5-min timeline. 0 = 30, 1 = no spreading,
	// negative = no limit (still at most flowspread.MaxParts buckets).
	SpreadMaxMinutes int
	// FlushLagSeconds is how long after each 5-min / 30-min boundary the
	// flushes run, so flows exported just before the boundary are in
	// (flowstore.flush_lag_seconds). 0 = 10; negative = 0 (right on the
	// boundary).
	FlushLagSeconds int
}

// DefaultSettings are the pre-Phase-1 hardcoded values (plus the Phase-2 daily
// rollup retention).
func DefaultSettings() Settings {
	return Settings{
		RetentionDays:         7,
		TimelineRetentionDays: 30,
		DailyRetentionDays:    730,
		TopIPs:                50,
		TopPrefixes:           20,
		TopPorts:              10,
		MaxTrackedIPs:         10000,
		MaxTrackedPrefixes:    1000,
		MaxTrackedPorts:       500,
		DailyASNIfaceMinShare: 1e-6,
		WriteBatchRows:        sqlite.DefaultWriteBatchRows,
		SpreadMaxMinutes:      30,
		FlushLagSeconds:       10,
	}
}

// withDefaults fills zero fields so direct callers (tests, future embedders)
// get sane behaviour even without config normalisation.
func (st Settings) withDefaults() Settings {
	d := DefaultSettings()
	def := func(v *int, dv int) {
		if *v == 0 {
			*v = dv
		}
	}
	def(&st.RetentionDays, d.RetentionDays)
	def(&st.TimelineRetentionDays, d.TimelineRetentionDays)
	def(&st.DailyRetentionDays, d.DailyRetentionDays)
	def(&st.TopIPs, d.TopIPs)
	def(&st.TopPrefixes, d.TopPrefixes)
	def(&st.TopPorts, d.TopPorts)
	def(&st.MaxTrackedIPs, d.MaxTrackedIPs)
	def(&st.MaxTrackedPrefixes, d.MaxTrackedPrefixes)
	def(&st.MaxTrackedPorts, d.MaxTrackedPorts)
	if st.DailyASNIfaceMinShare == 0 {
		st.DailyASNIfaceMinShare = d.DailyASNIfaceMinShare
	}
	def(&st.WriteBatchRows, d.WriteBatchRows)
	def(&st.SpreadMaxMinutes, d.SpreadMaxMinutes)
	def(&st.FlushLagSeconds, d.FlushLagSeconds)
	if st.FlushLagSeconds < 0 {
		st.FlushLagSeconds = 0
	}
	return st
}

// underCap reports whether a map with n entries may accept another one under
// cap. Negative cap = unlimited.
func underCap(n, cap int) bool {
	return cap < 0 || n < cap
}

// queryLimits returns the effective Settings for the read-side query helpers,
// which are free functions without a Store receiver. Falls back to defaults
// when the singleton is not initialised (tests, early startup). Negative
// top-N values flow into SQL as `LIMIT -1`, which SQLite treats as unlimited.
func queryLimits() Settings {
	if Global != nil {
		return Global.limits
	}
	return DefaultSettings()
}

// ── Key types ─────────────────────────────────────────────────────────────────

type tlKey struct {
	ts  int64 // 5-min aligned unix epoch
	asn uint32
	dir string // "in" | "out"
}

type detailKey struct {
	ts  int64 // 30-min-aligned unix epoch (1800s buckets)
	asn uint32
	dir string // "in" | "out"
}

type ipKey struct {
	peerIP  string
	localIP string
	proto   uint8
	dstPort uint16
}

// ── Value / accumulator types ─────────────────────────────────────────────────

// counter is a generic bytes/packets/flows accumulator.
type counter struct {
	bytes   uint64
	packets uint64
	flows   uint64
}

func (c *counter) add(bytes, packets uint64) {
	c.bytes += bytes
	c.packets += packets
	c.flows++
}

// ipCounter extends counter with the peer IP's country (set once at insert).
type ipCounter struct {
	country string
	counter
}

// tlVal accumulates 5-min timeline data for one (asn, dir) slot.
type tlVal struct {
	asnName string
	counter
	ifaces map[string]uint64 // ifaceName → bytes
}

// detailAccum holds all 30-min detail accumulators for one (asn, dir) bucket.
type detailAccum struct {
	asnName string
	ips     map[ipKey]*ipCounter // top IPs
	pfx     map[string]*counter  // top BGP prefixes
	proto   map[uint8]*counter   // proto number → counter
	country map[string]*counter  // ISO country code → counter
	ports   map[uint16]*counter  // dst port → counter
	// TCP flag counters — TCP flows only
	tcpFlows                     uint64
	synCount, ackCount, rstCount uint64
	finCount, pshCount, urgCount uint64
}

// metaDelta carries the per-flush delta for flowstore_asn_meta.
type metaDelta struct {
	asnName   string
	firstSeen int64
	lastSeen  int64
	deltaIn   uint64 // bytes accumulated since last flush
	deltaOut  uint64
}

// metaAccum tracks running state for an ASN in memory (never reset).
type metaAccum struct {
	asnName   string
	firstSeen int64
	lastSeen  int64
	// running delta counters, reset to 0 after each flush
	pendingIn  uint64
	pendingOut uint64
}

// ── Store ─────────────────────────────────────────────────────────────────────

// Store is the central in-memory accumulator and SQLite writer.
type Store struct {
	mu sync.Mutex

	// 5-min timeline accumulators — flushed and reset every 5 min.
	tl map[tlKey]*tlVal

	// 30-min detail accumulators — flushed and reset every 30 minutes.
	details map[detailKey]*detailAccum

	// Permanent ASN metadata — never reset, written as deltas on each 5-min flush.
	meta map[uint32]*metaAccum

	db     *sql.DB
	myASN  uint32
	dir    *flowdir.Classifier
	ranger cidranger.Ranger // for BGP prefix lookup on peer IPs
	geo    *enrich.GeoIP
	limits Settings // caps + retention, normalised via withDefaults
	// spreadMaxSec is how far back Accumulate spreads a record over the
	// timeline (spreadLimitSec applied).
	spreadMaxSec int64
}

// spreadLimitSec keeps spread bytes inside days the daily rollups have not
// rolled yet: a day is rolled rollupGraceSeconds after it ends, and bytes for
// it can still arrive up to one flush period plus the lag later.
func spreadLimitSec(st Settings) int64 {
	return rollupGraceSeconds - 300 - int64(st.FlushLagSeconds)
}

// effectiveSpreadSec applies spreadLimitSec to SpreadMaxMinutes, saying so
// when it has to cut the configured value.
func effectiveSpreadSec(st Settings) int64 {
	want, lim := flowspread.MaxSeconds(st.SpreadMaxMinutes), spreadLimitSec(st)
	if want < 0 || want > lim {
		log.Printf("[flowstore] ingest.spread_max_minutes=%d reaches past the daily rollup; "+
			"the 5-min timeline spreads at most %d min (the minute rings use the full value)",
			st.SpreadMaxMinutes, lim/60)
		return lim
	}
	return want
}

// ── Initialisation ────────────────────────────────────────────────────────────

// Init creates the schema, warms up meta from DB, starts flush goroutines,
// and sets Global. Call once from main, after telemetry.Init.
func Init(
	db *sql.DB,
	myASN uint32,
	myNets []*net.IPNet,
	dir *flowdir.Classifier, // shared direction classifier; nil = no upstream ifaces
	ranger cidranger.Ranger,
	geo *enrich.GeoIP,
	settings Settings,
) error {
	if err := initSchema(db); err != nil {
		return err
	}
	if err := initRollupSchema(db); err != nil {
		return err
	}
	if err := initASNIfaceRollupSchema(db); err != nil {
		return err
	}

	if dir == nil {
		dir = flowdir.New(nil, myNets)
	}
	s := &Store{
		tl:      make(map[tlKey]*tlVal),
		details: make(map[detailKey]*detailAccum),
		meta:    make(map[uint32]*metaAccum),
		db:      db,
		myASN:   myASN,
		dir:     dir,
		ranger:  ranger,
		geo:     geo,
		limits:  settings.withDefaults(),
	}
	s.spreadMaxSec = effectiveSpreadSec(s.limits)

	if err := s.warmupMeta(); err != nil {
		log.Printf("[flowstore] meta warmup failed: %v", err)
	}

	Global = s
	go s.loop()
	go s.maintainLoop()
	return nil
}

// maintainLoop rolls complete days into the Tier-2 tables and prunes, at
// startup (to catch up after downtime) and then every 24h. It runs apart from
// loop() so a long catch-up — several days of backlog, millions of rows in
// batches — never delays the 5-min / 30-min flushes, and it no longer blocks
// startup the way the synchronous startup rollup did.
//
// The ASN×iface rollup is also retried hourly (same goroutine, so never
// concurrently): the 24h tick is relative to process start, so without it
// yesterday could stay un-rolled for most of a day and every multi-day
// top_asns query would scan that day from the 5-min timeline. When there is
// nothing to roll it costs a MIN(ts) and a few hundred marker lookups.
func (s *Store) maintainLoop() {
	s.rollupAndPrune()
	daily := time.NewTicker(24 * time.Hour)
	hourly := time.NewTicker(time.Hour)
	defer daily.Stop()
	defer hourly.Stop()
	for {
		select {
		case <-daily.C:
			s.rollupAndPrune()
		case <-hourly.C:
			if err := s.rollupASNIface(); err != nil {
				log.Printf("[flowstore] asn×iface rollup: %v", err)
			}
		}
	}
}

// rollupAndPrune rolls completed days into the Tier-2 daily tables BEFORE the
// detail prune deletes them. If the rollup errored on any day, it SKIPS the
// detail prune — otherwise prune() could delete detail for a day that was
// never rolled (silent, permanent data loss). Detail retention has days of
// margin, so retrying next run is safe.
func (s *Store) rollupAndPrune() {
	start := time.Now()
	// Each source is pruned only if its own rollup succeeded: the detail
	// tables feed rollupDaily, flowstore_timeline_iface feeds rollupASNIface.
	if err := s.rollupDaily(); err != nil {
		log.Printf("[flowstore] rollup failed, skipping detail prune this run: %v", err)
	} else {
		s.pruneDetail()
	}
	if err := s.rollupASNIface(); err != nil {
		log.Printf("[flowstore] asn×iface rollup failed, skipping timeline prune this run: %v", err)
	} else {
		s.pruneTimeline()
	}
	// Daily-table prune is independent of the detail/rollup state.
	s.pruneDaily()
	s.pruneASNIface()
	log.Printf("[flowstore] rollup+prune done in %s", time.Since(start).Round(time.Second))
}

// untilNextBoundary is the wait until the next multiple of period plus lag.
func untilNextBoundary(now time.Time, period, lag time.Duration) time.Duration {
	next := now.Add(-lag).Truncate(period).Add(period + lag)
	return next.Sub(now)
}

// loop runs the 5-min and 30-min flushes, aligned to their bucket
// boundaries (+ flush_lag_seconds). Unaligned tickers split every bucket across two
// flushes, and the second one used to REPLACE the first's rows: flowstore
// kept only the part of each bucket after the ticker's phase (25–45% of the
// bytes in practice). The writes are additive now, and alignment keeps each
// bucket to one flush, so the detail tables' top-N caps hold per bucket.
func (s *Store) loop() {
	flushLag := time.Duration(s.limits.FlushLagSeconds) * time.Second
	t5m := time.NewTimer(untilNextBoundary(time.Now(), 5*time.Minute, flushLag))
	tDetail := time.NewTimer(untilNextBoundary(time.Now(), 30*time.Minute, flushLag))
	defer t5m.Stop()
	defer tDetail.Stop()

	for {
		select {
		case <-t5m.C:
			if err := s.flush5m(); err != nil {
				log.Printf("[flowstore] flush5m: %v", err)
			}
			t5m.Reset(untilNextBoundary(time.Now(), 5*time.Minute, flushLag))
		case <-tDetail.C:
			if err := s.flushDetail(); err != nil {
				log.Printf("[flowstore] flushDetail: %v", err)
			}
			tDetail.Reset(untilNextBoundary(time.Now(), 30*time.Minute, flushLag))
		}
	}
}

// ── Accumulate ────────────────────────────────────────────────────────────────

// Accumulate ingests one enriched flow event into the in-memory accumulators.
// Called from flow.FlowEnricher.enrichAndFeed via a FlowEvent mapping —
// must be fast and non-blocking.
func (s *Store) Accumulate(rec *FlowEvent) {
	inbound := s.classifyInbound(rec)

	// Resolve peer ASN, peer IP, local IP, and upstream interface name.
	var peerASN uint32
	var peerASNName, peerIP, localIP, ifaceName string
	var dir string

	if inbound {
		peerASN = rec.PeerSrcAS
		peerASNName = rec.PeerSrcASName
		peerIP = rec.SrcHost
		localIP = rec.DstHost
		ifaceName = rec.InputInterfaceName
		dir = "in"
	} else {
		peerASN = rec.PeerDstAS
		peerASNName = rec.PeerDstASName
		peerIP = rec.DstHost
		localIP = rec.SrcHost
		ifaceName = rec.OutputInterfaceName
		dir = "out"
	}

	// Skip unknown ASNs, our own ASN, and flows where the "peer" IP is ours.
	if peerASN == 0 || peerASN == s.myASN || s.isMyIP(peerIP) {
		return
	}

	now := time.Now()
	tsDetail := (now.Unix() / 1800) * 1800

	s.mu.Lock()
	defer s.mu.Unlock()

	// ── meta ──────────────────────────────────────────────────────────────────
	m := s.meta[peerASN]
	if m == nil {
		m = &metaAccum{asnName: peerASNName, firstSeen: now.Unix()}
		s.meta[peerASN] = m
	}
	m.lastSeen = now.Unix()
	if peerASNName != "" && m.asnName == "" {
		m.asnName = peerASNName
	}
	if inbound {
		m.pendingIn += rec.Bytes
	} else {
		m.pendingOut += rec.Bytes
	}

	// ── 5-min timeline ────────────────────────────────────────────────────────
	// Bytes are spread over the 5-min buckets the record covered (a 30-min
	// active-timeout export would otherwise land in one bucket); the flow is
	// counted once, in the arrival bucket. Past buckets may already be on
	// disk: flush5m adds to them (upsert), it never replaces.
	var buf [flowspread.MaxParts]flowspread.Part
	end := now.Unix()
	parts := flowspread.Split(buf[:0], flowspread.Window(end, rec.DurSec, s.spreadMaxSec), end, 300, rec.Bytes, rec.Packets)
	for i, p := range parts {
		tk := tlKey{p.Ts, peerASN, dir}
		tv := s.tl[tk]
		if tv == nil {
			tv = &tlVal{asnName: peerASNName}
			s.tl[tk] = tv
		}
		tv.bytes += p.Bytes
		tv.packets += p.Packets
		if i == len(parts)-1 {
			tv.flows++
		}
		if ifaceName != "" {
			if tv.ifaces == nil {
				tv.ifaces = make(map[string]uint64)
			}
			tv.ifaces[ifaceName] += p.Bytes
		}
	}

	// ── 30-min detail accumulators ────────────────────────────────────────────
	hk := detailKey{tsDetail, peerASN, dir}
	ha := s.details[hk]
	if ha == nil {
		ha = &detailAccum{
			asnName: peerASNName,
			ips:     make(map[ipKey]*ipCounter),
			pfx:     make(map[string]*counter),
			proto:   make(map[uint8]*counter),
			country: make(map[string]*counter),
			ports:   make(map[uint16]*counter),
		}
		s.details[hk] = ha
	}

	// Top IPs
	ik := ipKey{peerIP, localIP, rec.Proto, rec.DstPort}
	if iv := ha.ips[ik]; iv != nil {
		iv.add(rec.Bytes, rec.Packets)
	} else if underCap(len(ha.ips), s.limits.MaxTrackedIPs) {
		ha.ips[ik] = &ipCounter{
			country: s.geoCountry(peerIP),
			counter: counter{rec.Bytes, rec.Packets, 1},
		}
	}

	// Top prefixes (BGP-derived, /24 fallback)
	if pfx := s.lookupPrefix(peerIP); pfx != "" {
		if pv := ha.pfx[pfx]; pv != nil {
			pv.add(rec.Bytes, rec.Packets)
		} else if underCap(len(ha.pfx), s.limits.MaxTrackedPrefixes) {
			ha.pfx[pfx] = &counter{rec.Bytes, rec.Packets, 1}
		}
	}

	// Protocol breakdown
	if pv := ha.proto[rec.Proto]; pv != nil {
		pv.add(rec.Bytes, rec.Packets)
	} else {
		ha.proto[rec.Proto] = &counter{rec.Bytes, rec.Packets, 1}
	}

	// Country breakdown
	if c := s.geoCountry(peerIP); c != "" {
		if cv := ha.country[c]; cv != nil {
			cv.add(rec.Bytes, rec.Packets)
		} else {
			ha.country[c] = &counter{rec.Bytes, rec.Packets, 1}
		}
	}

	// Top destination ports
	if rec.DstPort > 0 {
		if pv := ha.ports[rec.DstPort]; pv != nil {
			pv.add(rec.Bytes, rec.Packets)
		} else if underCap(len(ha.ports), s.limits.MaxTrackedPorts) {
			ha.ports[rec.DstPort] = &counter{rec.Bytes, rec.Packets, 1}
		}
	}

	// TCP flags (TCP only)
	if rec.Proto == 6 {
		ha.tcpFlows++
		f := rec.TCPFlags
		if f&0x02 != 0 {
			ha.synCount++
		}
		if f&0x10 != 0 {
			ha.ackCount++
		}
		if f&0x04 != 0 {
			ha.rstCount++
		}
		if f&0x01 != 0 {
			ha.finCount++
		}
		if f&0x08 != 0 {
			ha.pshCount++
		}
		if f&0x20 != 0 {
			ha.urgCount++
		}
	}
}

// ── Direction classification ──────────────────────────────────────────────────

// classifyInbound delegates to the shared flowdir.Classifier so flowstore and
// telemetry can never diverge on the 3-tier direction logic (see CLAUDE.md rule 7).
func (s *Store) classifyInbound(rec *FlowEvent) bool {
	return s.dir.Classify(rec.Exporter, rec.InputInterface, rec.OutputInterface, rec.SrcHost, rec.DstHost, rec.FlowDirection).Inbound
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func (s *Store) isMyIP(ipStr string) bool {
	return s.dir.IsMyIP(ipStr)
}

// lookupPrefix returns the most-specific BGP prefix containing ipStr,
// falling back to a /24 approximation when the ranger has no entry.
func (s *Store) lookupPrefix(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if s.ranger != nil {
		entries, err := s.ranger.ContainingNetworks(ip)
		if err == nil && len(entries) > 0 {
			best := entries[0]
			bestLen, _ := best.Network().Mask.Size()
			for _, e := range entries[1:] {
				if l, _ := e.Network().Mask.Size(); l > bestLen {
					bestLen = l
					best = e
				}
			}
			n := best.Network()
			return n.String()
		}
	}
	// Fallback: /24 approximation (IPv4 only).
	if ip4 := ip.To4(); ip4 != nil {
		return net.IP{ip4[0], ip4[1], ip4[2], 0}.String() + "/24"
	}
	return ""
}

func (s *Store) geoCountry(ipStr string) string {
	if s.geo == nil {
		return ""
	}
	return s.geo.GetCountry(ipStr)
}
