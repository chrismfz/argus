package telemetry

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openRingDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "ring.db")+"?mode=rwc")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, f := range []func(*sql.DB) error{InitRingSchema, InitASNRingSchema, InitIfaceRingSchema} {
		if err := f(db); err != nil {
			t.Fatalf("schema: %v", err)
		}
	}
	return db
}

// fillMinute puts one minute of traffic into the global ring, as Ingest would.
func fillMinute(ts int64, bytes uint64) {
	slot := int((ts / 60) % RingSize)
	Global.ring[slot] = MinuteBucket{Ts: ts, BytesIn: bytes, FlowsIn: 1}
	Global.asnRing[slot] = map[uint32]*asnMinCount{64500: {name: "TEST", bytesIn: bytes, flowsIn: 1}}
	Global.ifaceRing[slot] = map[uint32]*ifaceMinCount{3: {name: "sfp2", bytesIn: bytes, flowsIn: 1}}
}

func tsSet(t *testing.T, db *sql.DB, table string) map[int64]bool {
	t.Helper()
	rows, err := db.Query(`SELECT ts FROM ` + table)
	if err != nil {
		t.Fatalf("query %s: %v", table, err)
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out[ts] = true
	}
	return out
}

// TestPersistChangesWritesOnlyNewMinutes covers the incremental flush: only
// the minutes at/after flushedFrom are written whole, flushedFrom=0 writes the
// whole ring, and a re-flush updates rather than duplicates.
func TestPersistChangesWritesOnlyNewMinutes(t *testing.T) {
	prev := Global
	t.Cleanup(func() { Global = prev })
	Init(65000, "me", nil, nil)

	now := minEpoch(time.Now())
	old, mark, cur := now-30*60, now-5*60, now
	fillMinute(old, 100)
	fillMinute(mark, 200)
	fillMinute(cur, 300)

	tables := []string{"telemetry_buckets", "telemetry_asn_buckets", "telemetry_iface_buckets"}
	persist := func(db *sql.DB, from int64) {
		t.Helper()
		Global.SetFlushedFrom(from)
		if _, err := PersistChanges(db, cur, 0); err != nil {
			t.Fatalf("PersistChanges: %v", err)
		}
	}

	db := openRingDB(t)
	persist(db, mark)
	for _, table := range tables {
		got := tsSet(t, db, table)
		if len(got) != 2 || !got[mark] || !got[cur] || got[old] {
			t.Fatalf("%s from mark: got minutes %v; want only %d and %d", table, got, mark, cur)
		}
	}
	// Nothing changed since: the next flush writes only the current minute.
	if n, err := PersistChanges(db, cur, 0); err != nil || n != 3 {
		t.Fatalf("idle flush wrote %d rows (%v), want 3 (current minute)", n, err)
	}

	full := openRingDB(t)
	persist(full, 0)
	for _, table := range tables {
		if got := tsSet(t, full, table); len(got) != 3 {
			t.Fatalf("%s from 0: got %d minutes; want the whole ring (3)", table, len(got))
		}
	}

	fillMinute(mark, 999)
	persist(db, mark)
	var bytesIn uint64
	var n int
	if err := db.QueryRow(`SELECT COUNT(*), MAX(bytes_in) FROM telemetry_asn_buckets WHERE ts = ?`, mark).Scan(&n, &bytesIn); err != nil {
		t.Fatalf("query: %v", err)
	}
	if n != 1 || bytesIn != 999 {
		t.Fatalf("minute after re-flush: rows=%d bytes_in=%d; want 1 row with 999", n, bytesIn)
	}
}
