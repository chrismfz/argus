package flowstore

import (
	"net"
	"testing"
	"time"

	"argus/internal/flowdir"
)

// Two flushes of the same 5-min / 30-min bucket must add up, not replace:
// with unaligned tickers the second flush used to keep only its own part.
func TestFlushesAreAdditive(t *testing.T) {
	db := openTestDB(t)
	s := &Store{db: db, limits: Settings{}.withDefaults(),
		tl: map[tlKey]*tlVal{}, details: map[detailKey]*detailAccum{}, meta: map[uint32]*metaAccum{}}

	k := tlKey{ts: 1800, asn: 64500, dir: "out"}
	dk := detailKey{ts: 1800, asn: 64500, dir: "out"}
	fill := func(b uint64) {
		s.tl[k] = &tlVal{asnName: "far", counter: counter{b, 1, 1}, ifaces: map[string]uint64{"sfp1": b}}
		s.details[dk] = &detailAccum{
			ips:      map[ipKey]*ipCounter{{peerIP: "192.0.2.1", localIP: "10.0.0.1", proto: 6, dstPort: 443}: {counter: counter{b, 1, 1}}},
			pfx:      map[string]*counter{"192.0.2.0/24": {b, 1, 1}},
			proto:    map[uint8]*counter{6: {b, 1, 1}},
			country:  map[string]*counter{"GR": {b, 1, 1}},
			ports:    map[uint16]*counter{443: {b, 1, 1}},
			tcpFlows: 1, synCount: 1,
		}
	}
	for _, b := range []uint64{100, 250} {
		fill(b)
		if err := s.flush5m(); err != nil {
			t.Fatal(err)
		}
		if err := s.flushDetail(); err != nil {
			t.Fatal(err)
		}
	}
	for table, q := range map[string]string{
		"timeline":   `SELECT bytes FROM flowstore_timeline`,
		"iface":      `SELECT bytes FROM flowstore_timeline_iface`,
		"top_ips":    `SELECT bytes FROM flowstore_top_ips`,
		"prefixes":   `SELECT bytes FROM flowstore_top_prefixes`,
		"proto":      `SELECT bytes FROM flowstore_proto`,
		"country":    `SELECT bytes FROM flowstore_country`,
		"ports":      `SELECT bytes FROM flowstore_ports`,
		"tcp_flows*": `SELECT tcp_flows * 175 FROM flowstore_tcp_flags`,
	} {
		var got int64
		if err := db.QueryRow(q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if got != 350 {
			t.Fatalf("%s = %d, want 350", table, got)
		}
	}
	var name string
	db.QueryRow(`SELECT asn_name FROM flowstore_timeline`).Scan(&name)
	if name != "far" {
		t.Fatalf("asn_name = %q", name)
	}
}

// A 30-min record lands spread over the 5-min buckets it covered.
func TestAccumulateSpreadsTimeline(t *testing.T) {
	_, mine, _ := net.ParseCIDR("10.0.0.0/8")
	s := &Store{limits: Settings{}.withDefaults(), dir: flowdir.New(nil, []*net.IPNet{mine}),
		tl: map[tlKey]*tlVal{}, details: map[detailKey]*detailAccum{}, meta: map[uint32]*metaAccum{}}
	s.Accumulate(&FlowEvent{
		SrcHost: "10.0.0.1", DstHost: "192.0.2.1", FlowDirection: 1,
		PeerDstAS: 64500, OutputInterfaceName: "sfp2",
		Bytes: 1_800_000, Packets: 1800, DurSec: 1800,
	})
	var bytes, flows uint64
	var ifBytes uint64
	for k, v := range s.tl {
		if k.asn != 64500 {
			continue
		}
		bytes += v.bytes
		flows += v.flows
		ifBytes += v.ifaces["sfp2"]
	}
	if len(s.tl) < 6 || bytes != 1_800_000 || ifBytes != 1_800_000 || flows != 1 {
		t.Fatalf("buckets=%d bytes=%d iface=%d flows=%d", len(s.tl), bytes, ifBytes, flows)
	}
}

func TestUntilNextBoundary(t *testing.T) {
	base := time.Date(2026, 12, 16, 20, 13, 19, 0, time.UTC)
	if d := untilNextBoundary(base, 5*time.Minute, 10*time.Second); d != 1*time.Minute+51*time.Second {
		t.Fatalf("5m: %v", d)
	}
	if d := untilNextBoundary(base, 30*time.Minute, 10*time.Second); d != 16*time.Minute+51*time.Second {
		t.Fatalf("30m: %v", d)
	}
	// Just before boundary+lag: fires at this boundary, not the next one.
	at := time.Date(2026, 12, 16, 20, 15, 5, 0, time.UTC)
	if d := untilNextBoundary(at, 5*time.Minute, 10*time.Second); d != 5*time.Second {
		t.Fatalf("pre-lag: %v", d)
	}
}
