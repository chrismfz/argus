package flowstore

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openRollupDB(t *testing.T) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "rollup_test.db")
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=rwc&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := initSchema(db); err != nil {
		t.Fatalf("initSchema: %v", err)
	}
	if err := initRollupSchema(db); err != nil {
		t.Fatalf("initRollupSchema: %v", err)
	}
	if err := initASNIfaceRollupSchema(db); err != nil {
		t.Fatalf("initASNIfaceRollupSchema: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func insTopIP(t *testing.T, db *sql.DB, ts int64, asn uint32, dir, peerIP string, port int, bytes int64) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO flowstore_top_ips
		(ts, asn, dir, peer_ip, local_ip, proto, dst_port, country, bytes, packets, flows)
		VALUES (?, ?, ?, ?, '10.0.0.1', 6, ?, 'US', ?, 1, 1)`,
		ts, asn, dir, peerIP, port, bytes)
	if err != nil {
		t.Fatalf("insert top_ip: %v", err)
	}
}

func TestRollupAggregatesAndCaps(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{TopIPs: 50}.withDefaults()}

	// Use yesterday so rollupDaily treats it as a complete day.
	day := dayStart(time.Now().UTC().Unix()) - 2*daySeconds
	b0 := day + 0*1800     // first 30-min bucket
	b1 := day + 1*1800     // second bucket (same day)
	other := day + 12*3600 // noon, same day

	// ASN 100: 60 distinct peer IPs (past the top-50 cut). Give ip #0 traffic
	// in TWO buckets so we can check the daily SUM.
	for i := 0; i < 60; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		insTopIP(t, db, b0, 100, "in", ip, 443, int64(1000+i)) // higher i = more bytes
	}
	insTopIP(t, db, b1, 100, "in", "203.0.113.0", 443, 500) // ip .0 again, different bucket
	// ASN 200: a couple of IPs.
	insTopIP(t, db, other, 200, "out", "198.51.100.7", 80, 9999)

	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollupDaily: %v", err)
	}

	// ── top-N cut per (asn, dir): ASN 100 must keep exactly 50 IP rows. ──
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_daily_ips WHERE day=? AND asn=100 AND dir='in'`, day).Scan(&n)
	if n != 50 {
		t.Fatalf("expected top-50 IPs for ASN 100, got %d", n)
	}

	// ── per-IP daily SUM across buckets: ip .0 = 1000 + 500 = 1500. ──
	// (ip .0 has the LOWEST per-bucket bytes so it may fall outside the ASN
	// top-50, but the per-IP totals table keeps ALL IPs regardless.)
	var total int64
	err := db.QueryRow(`SELECT bytes FROM flowstore_daily_ip_totals
		WHERE day=? AND peer_ip='203.0.113.0' AND dir='in'`, day).Scan(&total)
	if err != nil {
		t.Fatalf("ip_totals for .0: %v", err)
	}
	if total != 1500 {
		t.Fatalf("per-IP daily total for .0 = %d, want 1500 (1000+500)", total)
	}

	// ── per-IP totals keeps ALL 60 IPs (no top-N). ──
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_daily_ip_totals WHERE day=? AND dir='in'`, day).Scan(&n)
	if n != 60 {
		t.Fatalf("per-IP totals should keep all 60 IPs, got %d", n)
	}

	// ── ASN 200 rolled independently. ──
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_daily_ips WHERE day=? AND asn=200`, day).Scan(&n)
	if n != 1 {
		t.Fatalf("ASN 200 should have 1 daily IP row, got %d", n)
	}
}

func TestRollupIdempotent(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: DefaultSettings()}
	day := dayStart(time.Now().UTC().Unix()) - 2*daySeconds
	insTopIP(t, db, day+1800, 100, "in", "203.0.113.5", 443, 1000)

	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollup 1: %v", err)
	}
	// Second run must be a no-op (day already rolled) — not double the totals.
	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollup 2: %v", err)
	}
	var total int64
	db.QueryRow(`SELECT bytes FROM flowstore_daily_ip_totals WHERE day=? AND peer_ip='203.0.113.5'`, day).Scan(&total)
	if total != 1000 {
		t.Fatalf("idempotency broken: total=%d, want 1000 (rolled twice?)", total)
	}
	// And rollupOneDay directly is also idempotent (DELETE-then-insert).
	if err := s.rollupOneDay(day); err != nil {
		t.Fatalf("rollupOneDay: %v", err)
	}
	db.QueryRow(`SELECT bytes FROM flowstore_daily_ip_totals WHERE day=? AND peer_ip='203.0.113.5'`, day).Scan(&total)
	if total != 1000 {
		t.Fatalf("rollupOneDay not idempotent: total=%d", total)
	}
}

// TestRollupWindowExceedsRetention is the F2 regression: the rollup scan window
// must NOT be tied to detail retention, so a day older than RetentionDays (e.g.
// detail that survived a downtime gap) is still rolled before it can be pruned.
// With the old window = min(RetentionDays, 60), a 15-day-old day at retention=7
// was silently skipped.
func TestRollupWindowExceedsRetention(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{RetentionDays: 7}.withDefaults()}

	day := dayStart(time.Now().UTC().Unix()) - 15*daySeconds // older than 7d retention
	insTopIP(t, db, day+1800, 100, "in", "203.0.113.5", 443, 1234)

	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollupDaily: %v", err)
	}
	var total int64
	err := db.QueryRow(`SELECT bytes FROM flowstore_daily_ip_totals
		WHERE day=? AND peer_ip='203.0.113.5'`, day).Scan(&total)
	if err != nil {
		t.Fatalf("15-day-old day was not rolled (window tied to retention?): %v", err)
	}
	if total != 1234 {
		t.Fatalf("rolled value wrong: %d", total)
	}
}

// TestRollupEmptyDayMarkedOnce is the F5/F6 regression: a day with no detail is
// still marked done (via the marker table) and not re-rolled every tick.
func TestRollupEmptyDayMarkedOnce(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{RetentionDays: 7}.withDefaults()}

	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollupDaily: %v", err)
	}
	var markers int
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_rollup_done`).Scan(&markers)
	if markers == 0 {
		t.Fatal("expected settled days to be marked done even with no detail")
	}
	// A settled empty day is marked done.
	day := dayStart(time.Now().UTC().Unix()) - 3*daySeconds
	var one int
	if err := db.QueryRow(`SELECT 1 FROM flowstore_rollup_done WHERE day=?`, day).Scan(&one); err != nil {
		t.Fatalf("empty settled day not marked done: %v", err)
	}
	// Re-running does not change the marker count (no re-roll churn).
	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollupDaily 2: %v", err)
	}
	var markers2 int
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_rollup_done`).Scan(&markers2)
	if markers2 != markers {
		t.Fatalf("marker count changed on re-run (%d -> %d): empty days re-scanned?", markers, markers2)
	}
}

func TestRollupSkipsIncompleteToday(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: DefaultSettings()}
	today := dayStart(time.Now().UTC().Unix())
	insTopIP(t, db, today+60, 100, "in", "203.0.113.9", 443, 1000) // today, not complete

	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollup: %v", err)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_daily_ips WHERE day=?`, today).Scan(&n)
	if n != 0 {
		t.Fatalf("today's (incomplete) day must not be rolled, got %d rows", n)
	}
}

func TestPruneDaily(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{DailyRetentionDays: 30}.withDefaults()}

	today := dayStart(time.Now().UTC().Unix())
	oldDay := today - 40*daySeconds  // past 30d retention
	freshDay := today - 5*daySeconds // within retention
	for _, d := range []int64{oldDay, freshDay} {
		_, err := db.Exec(`INSERT INTO flowstore_daily_ip_totals (day, peer_ip, dir, bytes, packets, flows)
			VALUES (?, '203.0.113.1', 'in', 1, 1, 1)`, d)
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	s.pruneDaily()

	var days []int64
	rows, _ := db.Query(`SELECT day FROM flowstore_daily_ip_totals ORDER BY day`)
	defer rows.Close()
	for rows.Next() {
		var d int64
		rows.Scan(&d)
		days = append(days, d)
	}
	if len(days) != 1 || days[0] != freshDay {
		t.Fatalf("pruneDaily kept wrong rows: %v (want just %d)", days, freshDay)
	}

	// Negative retention keeps everything.
	s2 := &Store{db: db, limits: Settings{DailyRetentionDays: -1}.withDefaults()}
	_, _ = db.Exec(`INSERT INTO flowstore_daily_ip_totals (day, peer_ip, dir, bytes, packets, flows)
		VALUES (?, '203.0.113.2', 'in', 1, 1, 1)`, oldDay)
	s2.pruneDaily()
	var cnt int
	db.QueryRow(`SELECT COUNT(*) FROM flowstore_daily_ip_totals`).Scan(&cnt)
	if cnt != 2 {
		t.Fatalf("negative retention must keep all, got %d rows", cnt)
	}
}

// TestRollupCountryChangeSameKey is the regression for the production failure
// "UNIQUE constraint failed: flowstore_daily_ips…": the same IP pair seen with
// two countries in one day (GeoIP update) must roll into ONE row, not abort the
// day — which also blocked every detail prune behind it.
func TestRollupCountryChangeSameKey(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: DefaultSettings()}
	day := dayStart(time.Now().UTC().Unix()) - 2*daySeconds
	for i, cc := range []string{"", "GR", "DE"} {
		if _, err := db.Exec(`INSERT INTO flowstore_top_ips
			(ts, asn, dir, peer_ip, local_ip, proto, dst_port, country, bytes, packets, flows)
			VALUES (?, 100, 'in', '203.0.113.9', '10.0.0.1', 6, 443, ?, 100, 1, 1)`,
			day+int64(i)*1800, cc); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	if err := s.rollupDaily(); err != nil {
		t.Fatalf("rollupDaily: %v", err)
	}
	var n int
	var bytes int64
	var cc string
	if err := db.QueryRow(`SELECT COUNT(*), SUM(bytes), MAX(country) FROM flowstore_daily_ips WHERE day=?`, day).
		Scan(&n, &bytes, &cc); err != nil {
		t.Fatalf("query: %v", err)
	}
	if n != 1 || bytes != 300 || cc != "GR" {
		t.Fatalf("got rows=%d bytes=%d country=%q, want 1 row, 300 bytes, GR (MAX)", n, bytes, cc)
	}
	if done, _ := s.dayRolled(day); !done {
		t.Fatal("day must be marked rolled")
	}
}

// TestRollupSmallBatchesMatchesUnbatched rolls the same data with tiny write
// batches and unbatched, and checks the daily tables come out identical.
func TestRollupSmallBatchesMatchesUnbatched(t *testing.T) {
	day := dayStart(time.Now().UTC().Unix()) - 2*daySeconds
	snapshot := func(batch int) map[string]int64 {
		db := openRollupDB(t)
		s := &Store{db: db, limits: Settings{TopIPs: 5, TopPrefixes: 3, WriteBatchRows: batch}.withDefaults()}
		for i := 0; i < 40; i++ {
			insTopIP(t, db, day+int64(i%4)*1800, uint32(100+i%3), "in", fmt.Sprintf("198.51.100.%d", i), 443, int64(10*i+1))
			if _, err := db.Exec(`INSERT INTO flowstore_top_prefixes (ts, asn, dir, prefix, bytes, packets, flows)
				VALUES (?, ?, 'in', ?, ?, 1, 1)`, day+int64(i%4)*1800, 100+i%3, fmt.Sprintf("10.%d.0.0/16", i), 5*i+1); err != nil {
				t.Fatalf("insert prefix: %v", err)
			}
		}
		// Leftover partial rollup from an interrupted run: must be cleared.
		if _, err := db.Exec(`INSERT INTO flowstore_daily_ip_totals (day, peer_ip, dir, bytes) VALUES (?, 'stale', 'in', 1)`, day); err != nil {
			t.Fatalf("insert stale: %v", err)
		}
		if err := s.rollupDaily(); err != nil {
			t.Fatalf("batch=%d rollupDaily: %v", batch, err)
		}
		out := map[string]int64{}
		for _, tbl := range dailyTables {
			var n, b int64
			db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(bytes),0) FROM `+tbl+` WHERE day=?`, day).Scan(&n, &b)
			out[tbl+".rows"], out[tbl+".bytes"] = n, b
		}
		return out
	}
	small, unbatched := snapshot(3), snapshot(-1)
	if fmt.Sprint(small) != fmt.Sprint(unbatched) {
		t.Fatalf("batched rollup differs:\n batch=3:  %v\n unbatched: %v", small, unbatched)
	}
	if small["flowstore_daily_ip_totals.rows"] != 40 || small["flowstore_daily_ips.rows"] != 15 ||
		small["flowstore_daily_prefixes.rows"] != 9 {
		t.Fatalf("unexpected rollup shape: %v", small)
	}
}
