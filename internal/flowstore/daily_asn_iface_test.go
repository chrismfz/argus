package flowstore

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
	"time"
)

func asnIfaceBytes(t *testing.T, db *sql.DB, day int64, asn uint32, dir, iface string) int64 {
	t.Helper()
	var b int64
	err := db.QueryRow(`SELECT bytes FROM flowstore_daily_asn_iface
		WHERE day=? AND asn=? AND dir=? AND iface=?`, day, asn, dir, iface).Scan(&b)
	if err != nil {
		t.Fatalf("rollup row day=%d asn=%d %s %s: %v", day, asn, dir, iface, err)
	}
	return b
}

func countQ(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// testNow pins the rollup clock for these tests: midday UTC, well past
// rollupGraceSeconds after the previous day ended, so "yesterday" is always
// settled no matter when the tests run (they used to fail 00:00–01:00 UTC).
var testNow = time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC).Unix()

// TestRollupASNIfaceGrace checks a just-ended day waits rollupGraceSeconds
// before it is rolled: at 00:30 UTC yesterday is not rolled, at 01:00 it is.
func TestRollupASNIfaceGrace(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{}.withDefaults()}
	today := dayStart(testNow)
	yesterday := today - daySeconds
	insIfaceRow(t, db, yesterday, 24940, "out", "sfp1-Synapsecom", 100)

	if err := s.rollupASNIfaceAt(today + 1800); err != nil { // 00:30
		t.Fatal(err)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface_done`); n != 0 {
		t.Fatalf("yesterday rolled inside the grace period (%d markers)", n)
	}
	if err := s.rollupASNIfaceAt(today + rollupGraceSeconds); err != nil { // 01:00
		t.Fatal(err)
	}
	if b := asnIfaceBytes(t, db, yesterday, 24940, "out", "sfp1-Synapsecom"); b != 100 {
		t.Fatalf("yesterday after grace = %d, want 100", b)
	}
}

func TestRollupASNIfaceIdempotent(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{}.withDefaults()}

	today := dayStart(testNow)
	d1, d2 := today-2*daySeconds, today-daySeconds
	// The oldest timeline row is mid-day on d0: d0's start is "already pruned",
	// so it must not be rolled as if complete.
	d0 := today - 3*daySeconds
	insIfaceRow(t, db, d0+3600, 6799, "out", "sfp2-GRIX", 1)

	insIfaceRow(t, db, d1, 24940, "out", "sfp1-Synapsecom", 100)
	insIfaceRow(t, db, d1+300, 24940, "out", "sfp1-Synapsecom", 50)
	insIfaceRow(t, db, d1+daySeconds-300, 24940, "out", "sfp2-GRIX", 7)
	insIfaceRow(t, db, d1, 24940, "in", "sfp1-Synapsecom", 3)
	insIfaceRow(t, db, d2+600, 13335, "out", "sfp2-GRIX", 900)

	for i := 0; i < 2; i++ { // second run must be a no-op
		if err := s.rollupASNIfaceAt(testNow); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface`); n != 4 {
			t.Fatalf("run %d: want 4 rollup rows, got %d", i, n)
		}
	}
	if b := asnIfaceBytes(t, db, d1, 24940, "out", "sfp1-Synapsecom"); b != 150 {
		t.Fatalf("d1 hetzner transit out = %d, want 150", b)
	}
	if b := asnIfaceBytes(t, db, d1, 24940, "out", "sfp2-GRIX"); b != 7 {
		t.Fatalf("d1 hetzner grix out = %d, want 7", b)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface WHERE day=?`, d0); n != 0 {
		t.Fatalf("partial oldest day d0 was rolled (%d rows)", n)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface_done WHERE day=?`, d0); n != 0 {
		t.Fatal("partial oldest day d0 was marked done")
	}
	// today is not settled — never rolled.
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface_done WHERE day>=?`, today); n != 0 {
		t.Fatal("today was marked done")
	}

	// A day whose marker is missing (crash part-way) is cleared and re-rolled,
	// not duplicated.
	db.Exec(`DELETE FROM flowstore_daily_asn_iface_done WHERE day=?`, d1)
	insIfaceRow(t, db, d1+600, 24940, "out", "sfp1-Synapsecom", 1000)
	if err := s.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	if b := asnIfaceBytes(t, db, d1, 24940, "out", "sfp1-Synapsecom"); b != 1150 {
		t.Fatalf("re-rolled d1 = %d, want 1150", b)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface WHERE day=?`, d1); n != 3 {
		t.Fatalf("re-rolled d1 has %d rows, want 3", n)
	}
}

func TestPruneASNIface(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{DailyRetentionDays: 2}.withDefaults()}

	today := dayStart(testNow)
	for d := today - 5*daySeconds; d < today; d += daySeconds {
		insIfaceRow(t, db, d, 1, "in", "x", 10)
	}
	if err := s.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	// Retention 2 days: only today-2 and today-1 are ever rolled.
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface_done`); n != 2 {
		t.Fatalf("want 2 rolled days within retention, got %d", n)
	}
	// Retention shrinks to 1 day: prune drops rows and markers together, and a
	// later rollup does not re-roll the pruned day.
	s.limits.DailyRetentionDays = 1
	s.pruneASNIfaceAt(testNow)
	if err := s.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface`); n != 1 {
		t.Fatalf("want 1 row after prune, got %d", n)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface_done`); n != 1 {
		t.Fatalf("want 1 marker after prune, got %d", n)
	}

	// Negative retention keeps everything.
	s.limits.DailyRetentionDays = -1
	s.pruneASNIfaceAt(testNow)
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface`); n != 1 {
		t.Fatalf("negative retention pruned rows: %d left", n)
	}
}

// TestQueryASNUpstreamSplitMixed checks a multi-day window reads whole rolled
// days from the rollup and the partial edges from the timeline, with the same
// totals a pure timeline scan would give.
func TestQueryASNUpstreamSplitMixed(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{}.withDefaults()}
	now := testNow
	today := dayStart(now)
	d1, d2 := today-2*daySeconds, today-daySeconds

	insIfaceRow(t, db, d1-2*daySeconds, 1, "out", "old", 1)         // oldest row; keeps d1 rollable
	insIfaceRow(t, db, d1-1800, 24940, "out", "sfp1-Synapsecom", 5) // partial day before d1
	insIfaceRow(t, db, d1+300, 24940, "out", "sfp1-Synapsecom", 100)
	insIfaceRow(t, db, d1+600, 13335, "out", "sfp2-GRIX", 40)
	insIfaceRow(t, db, d2+300, 24940, "out", "sfp2-GRIX", 20)
	insIfaceRow(t, db, d2+300, 13335, "in", "sfp1-Synapsecom", 8)
	insIfaceRow(t, db, today, 13335, "out", "sfp2-GRIX", 1000) // current partial day
	insTimelineName(t, db, d1, 24940, "HETZNER-AS")

	since := d1 - 3600
	until := now + 1
	before, err := QueryASNUpstreamSplit(context.Background(), db, since, until, 10, "both", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := s.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	rolled, _ := asnIfaceRolledDays(context.Background(), db, since, until)
	if !reflect.DeepEqual(rolled, []int64{d1, d2}) {
		t.Fatalf("rolled days = %v, want [%d %d]", rolled, d1, d2)
	}
	// Prove whole days now come from the rollup: drop their timeline rows
	// (as the timeline prune eventually will). Edges stay in the timeline.
	db.Exec(`DELETE FROM flowstore_timeline_iface WHERE ts >= ? AND ts < ?`, d1, today)

	after, err := QueryASNUpstreamSplit(context.Background(), db, since, until, 10, "both", "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("rollup-backed result differs from timeline result:\nbefore %+v\nafter  %+v", before, after)
	}
	if after.TotalOut != 5+100+40+20+1000 || after.TotalIn != 8 {
		t.Fatalf("totals in=%d out=%d", after.TotalIn, after.TotalOut)
	}
	if after.ASNs[0].ASN != 13335 || after.ASNs[1].Name != "HETZNER-AS" {
		t.Fatalf("ranking/names: %+v", after.ASNs)
	}

	// exclude_upstream still applies to rollup rows.
	ex, err := QueryASNUpstreamSplit(context.Background(), db, since, until, 10, "out", "grix")
	if err != nil {
		t.Fatal(err)
	}
	if ex.ExcludedOut != 40+20+1000 || ex.TotalOut != 105 {
		t.Fatalf("exclusion: excluded=%d total=%d", ex.ExcludedOut, ex.TotalOut)
	}
}

func TestPlanSplitSources(t *testing.T) {
	const D = daySeconds
	since, until := int64(D-100), int64(6*D+50)
	// Day 0 starts before since and day 6 ends after until: both ignored.
	// Days 1,2 contiguous; day 3 not rolled; day 4 rolled; day 5 not rolled.
	got := planSplitSources(since, until, []int64{0, 1 * D, 2 * D, 4 * D, 6 * D})
	want := []splitSource{
		{from: since, to: D},
		{rollup: true, from: D, to: 3 * D},
		{from: 3 * D, to: 4 * D},
		{rollup: true, from: 4 * D, to: 5 * D},
		{from: 5 * D, to: until},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if got := planSplitSources(since, until, nil); !reflect.DeepEqual(got, []splitSource{{from: since, to: until}}) {
		t.Fatalf("no rollup: %+v", got)
	}
}

func TestASNIfaceOldestWholeDay(t *testing.T) {
	db := openRollupDB(t)
	ctx := context.Background()
	const D = daySeconds
	if _, ok, err := ASNIfaceOldestWholeDay(ctx, db); err != nil || ok {
		t.Fatalf("empty DB: ok=%v err=%v", ok, err)
	}
	// Timeline starts mid-day 10: day 10 is partial, day 11 is the first whole day.
	insIfaceRow(t, db, 10*D+3600, 1, "in", "x", 1)
	if d, ok, _ := ASNIfaceOldestWholeDay(ctx, db); !ok || d != 11*D {
		t.Fatalf("timeline only: %d %v", d, ok)
	}
	// Timeline starting exactly at midnight makes that day whole.
	insIfaceRow(t, db, 10*D, 1, "in", "x", 1)
	if d, _, _ := ASNIfaceOldestWholeDay(ctx, db); d != 10*D {
		t.Fatalf("midnight start: %d", d)
	}
	// An older rolled day wins.
	db.Exec(`INSERT INTO flowstore_daily_asn_iface_done (day) VALUES (?)`, 3*D)
	if d, _, _ := ASNIfaceOldestWholeDay(ctx, db); d != 3*D {
		t.Fatalf("rolled: %d", d)
	}
}

// TestRollupASNIfaceFoldsTail checks min_share folding: tail rows become one
// "others" row per (dir, iface), totals and per-upstream sums are unchanged,
// and big ASNs are ranked exactly as before.
func TestRollupASNIfaceFoldsTail(t *testing.T) {
	db := openRollupDB(t)
	s := &Store{db: db, limits: Settings{DailyASNIfaceMinShare: 1e-3}.withDefaults()}
	today := dayStart(testNow)
	d := today - daySeconds
	insIfaceRow(t, db, d, 6799, "out", "sfp2-GRIX", 1_000_000)
	insIfaceRow(t, db, d, 24940, "out", "sfp1-Synapsecom", 500_000)
	for asn := uint32(64512); asn < 64522; asn++ { // 10 tail ASNs, 100 B each (< 1e-3 of 1.5 MB)
		insIfaceRow(t, db, d+300, asn, "out", "sfp1-Synapsecom", 100)
	}
	insIfaceRow(t, db, d+300, 64600, "in", "sfp2-GRIX", 50)

	ctx := context.Background()
	before, err := QueryASNUpstreamSplit(ctx, db, d, today, 10, "both", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	if n := countQ(t, db, `SELECT COUNT(*) FROM flowstore_daily_asn_iface`); n != 4 {
		t.Fatalf("want 2 kept + 2 others rows, got %d", n)
	}
	var asns, bytes int64
	db.QueryRow(`SELECT asns, bytes FROM flowstore_daily_asn_iface WHERE asn=? AND dir='out'`, ASNOthers).Scan(&asns, &bytes)
	if asns != 10 || bytes != 1000 {
		t.Fatalf("others out row: asns=%d bytes=%d", asns, bytes)
	}

	db.Exec(`DELETE FROM flowstore_timeline_iface`)
	after, err := QueryASNUpstreamSplit(ctx, db, d, today, 10, "both", "")
	if err != nil {
		t.Fatal(err)
	}
	if after.TotalIn != before.TotalIn || after.TotalOut != before.TotalOut ||
		!reflect.DeepEqual(after.PerUpstream, before.PerUpstream) {
		t.Fatalf("totals changed by folding:\nbefore %+v\nafter  %+v", before, after)
	}
	if !reflect.DeepEqual(after.ASNs[:2], before.ASNs[:2]) || len(after.ASNs) != 2 {
		t.Fatalf("ranked ASNs: %+v", after.ASNs)
	}
	if after.Others == nil || after.Others.BytesOut != 1000 || after.Others.BytesIn != 50 || !after.ASNCountIsMin {
		t.Fatalf("others: %+v min=%v", after.Others, after.ASNCountIsMin)
	}

	// Negative share keeps every ASN.
	db2 := openRollupDB(t)
	s2 := &Store{db: db2, limits: Settings{DailyASNIfaceMinShare: -1}.withDefaults()}
	insIfaceRow(t, db2, d, 6799, "out", "x", 1_000_000)
	insIfaceRow(t, db2, d, 64512, "out", "x", 1)
	if err := s2.rollupASNIfaceAt(testNow); err != nil {
		t.Fatal(err)
	}
	if n := countQ(t, db2, `SELECT COUNT(*) FROM flowstore_daily_asn_iface WHERE asn=?`, ASNOthers); n != 0 {
		t.Fatal("negative share folded rows")
	}
}

func TestQueryIfaceDailyBytes(t *testing.T) {
	db := openRollupDB(t)
	const D = daySeconds
	ins := func(day int64, asn uint32, dir, iface string, b int64) {
		if _, err := db.Exec(`INSERT INTO flowstore_daily_asn_iface (day, asn, dir, iface, bytes) VALUES (?,?,?,?,?)`,
			day, asn, dir, iface, b); err != nil {
			t.Fatal(err)
		}
	}
	ins(5*D, 1, "in", "a", 10)
	ins(5*D, 2, "in", "a", 5)
	ins(5*D, ASNOthers, "out", "a", 7) // folded tail still counts
	ins(5*D, 1, "out", "b", 3)
	ins(6*D, 1, "in", "a", 1)
	ins(7*D, 1, "in", "a", 100) // outside [5D, 7D)

	got, err := QueryIfaceDailyBytes(context.Background(), db, 5*D, 7*D)
	if err != nil {
		t.Fatal(err)
	}
	type k struct {
		day   int64
		iface string
	}
	want := map[k][2]uint64{
		{5 * D, "a"}: {15, 7},
		{5 * D, "b"}: {0, 3},
		{6 * D, "a"}: {1, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("rows: %+v", got)
	}
	for _, r := range got {
		w, ok := want[k{r.Day, r.Iface}]
		if !ok || w != [2]uint64{r.BytesIn, r.BytesOut} {
			t.Errorf("%+v, want %v", r, w)
		}
	}
}
