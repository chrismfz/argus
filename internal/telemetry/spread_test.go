package telemetry

import (
	"testing"
	"time"
)

// A 10-minute record is booked over the minutes it covered, not all in its
// arrival minute; totals stay exact, the flow is counted once, and the
// persister learns how far back the ring changed.
func TestIngestSpreadsLongFlow(t *testing.T) {
	prev := Global
	t.Cleanup(func() { Global = prev })
	Init(65000, "me", nil, nil)
	Global.SetSpreadMaxMinutes(30)
	cur := minEpoch(time.Now())
	Global.SetFlushedFrom(cur) // everything before this minute is "on disk"

	rec := &Record{
		SrcHost: "10.0.0.1", DstHost: "192.0.2.1",
		PeerSrcAS: 64500, PeerDstAS: 64500, PeerDstASName: "far",
		InputInterface: 7, OutputInterface: 7, OutputInterfaceName: "sfp1",
		Bytes: 6_000_000, Packets: 6000, DurSec: 600,
	}
	before := time.Now().Unix()
	Global.Ingest(rec)

	var minutes int
	var bytes, flows, asnBytes, ifBytes uint64
	for i := range Global.ring {
		b := Global.ring[i]
		if b.Ts == 0 {
			continue
		}
		got := b.BytesIn + b.BytesOut
		if got > 0 {
			minutes++
		}
		bytes += got
		flows += b.FlowsIn + b.FlowsOut
		if c := Global.asnRing[i][64500]; c != nil {
			asnBytes += c.bytesIn + c.bytesOut
		}
		if c := Global.ifaceRing[i][7]; c != nil {
			ifBytes += c.bytesIn + c.bytesOut
		}
	}
	if bytes != rec.Bytes || asnBytes != rec.Bytes || ifBytes != rec.Bytes {
		t.Fatalf("bytes ring/asn/iface = %d/%d/%d, want %d", bytes, asnBytes, ifBytes, rec.Bytes)
	}
	if minutes < 10 {
		t.Fatalf("spread over %d minutes, want >= 10", minutes)
	}
	if flows != 1 {
		t.Fatalf("flows = %d, want 1", flows)
	}
	// Only the keys the flow touched in already-persisted minutes are dirty.
	var oldest int64
	for k := range Global.dirtyASN {
		if k.asn != 64500 {
			t.Fatalf("unexpected dirty ASN %d", k.asn)
		}
		if oldest == 0 || k.ts < oldest {
			oldest = k.ts
		}
	}
	// Ingest reads the clock after `before`: allow one minute boundary between.
	want := ((before - 600) / 60) * 60
	if oldest < want || oldest > want+60 {
		t.Fatalf("oldest dirty minute = %d, want %d..%d", oldest, want, want+60)
	}
	if len(Global.dirtyIface) != len(Global.dirtyASN) || len(Global.dirtyMin) != len(Global.dirtyASN) {
		t.Fatalf("dirty sets: min=%d asn=%d iface=%d", len(Global.dirtyMin), len(Global.dirtyASN), len(Global.dirtyIface))
	}

	// The flush writes those rows plus the current minute(s), nothing else.
	db := openRingDB(t)
	n, err := PersistChanges(db, minEpoch(time.Now()), 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := 3 * (minutes); n < want-3 || n > want+3 {
		t.Fatalf("wrote %d rows, want ~%d", n, want)
	}
	if Global.dirtyASN != nil {
		t.Fatal("dirty set not cleared")
	}
	var dbBytes uint64
	if err := db.QueryRow(`SELECT SUM(bytes_in + bytes_out) FROM telemetry_asn_buckets`).Scan(&dbBytes); err != nil || dbBytes != rec.Bytes {
		t.Fatalf("asn bytes on disk = %d (%v), want %d", dbBytes, err, rec.Bytes)
	}
}

// A failed flush puts its rows back for the next one.
func TestPersistChangesRequeuesOnFailure(t *testing.T) {
	prev := Global
	t.Cleanup(func() { Global = prev })
	Init(65000, "me", nil, nil)
	Global.SetSpreadMaxMinutes(30)
	Global.SetFlushedFrom(minEpoch(time.Now()))
	Global.Ingest(&Record{SrcHost: "10.0.0.1", DstHost: "192.0.2.1", PeerSrcAS: 64500, PeerDstAS: 64500, Bytes: 5000, DurSec: 300})

	bad := openRingDB(t)
	bad.Close()
	if _, err := PersistChanges(bad, minEpoch(time.Now()), 0); err == nil {
		t.Fatal("want an error from a closed DB")
	}
	db := openRingDB(t)
	if _, err := PersistChanges(db, minEpoch(time.Now()), 0); err != nil {
		t.Fatal(err)
	}
	var got uint64
	if err := db.QueryRow(`SELECT SUM(bytes_in + bytes_out) FROM telemetry_asn_buckets`).Scan(&got); err != nil || got != 5000 {
		t.Fatalf("after retry: %d (%v), want 5000", got, err)
	}
}

// spread_max_minutes = 1 keeps the old behaviour: one minute.
func TestIngestSpreadDisabled(t *testing.T) {
	prev := Global
	t.Cleanup(func() { Global = prev })
	Init(65000, "me", nil, nil)
	Global.SetSpreadMaxMinutes(1)

	Global.Ingest(&Record{SrcHost: "10.0.0.1", DstHost: "192.0.2.1", Bytes: 1000, DurSec: 1800})
	n := 0
	for i := range Global.ring {
		if Global.ring[i].BytesIn+Global.ring[i].BytesOut > 0 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("minutes with bytes = %d, want 1", n)
	}
}
