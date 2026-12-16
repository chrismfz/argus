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
	Global.TakeOldestTouched()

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
	oldest := Global.TakeOldestTouched()
	if want := ((before - 600) / 60) * 60; oldest > want || oldest < want-60 {
		t.Fatalf("oldest touched = %d, want ~%d", oldest, want)
	}
	if again := Global.TakeOldestTouched(); again != 0 {
		t.Fatalf("mark not reset: %d", again)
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
