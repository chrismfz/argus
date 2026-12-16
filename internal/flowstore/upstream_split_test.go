package flowstore

import (
	"context"
	"database/sql"
	"testing"
)

func insIfaceRow(t *testing.T, db *sql.DB, ts int64, asn uint32, dir, iface string, bytes int64) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO flowstore_timeline_iface (ts, asn, dir, iface, bytes)
		VALUES (?, ?, ?, ?, ?)`, ts, asn, dir, iface, bytes); err != nil {
		t.Fatalf("insert iface row: %v", err)
	}
}

func insTimelineName(t *testing.T, db *sql.DB, ts int64, asn uint32, name string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO flowstore_timeline (ts, asn, asn_name, dir, bytes)
		VALUES (?, ?, ?, 'out', 1)`, ts, asn, name); err != nil {
		t.Fatalf("insert timeline row: %v", err)
	}
}

func TestQueryASNUpstreamSplit(t *testing.T) {
	db := openRollupDB(t)
	base := int64(1_000_000_000)

	// Hetzner: all on transit. Cloudflare: mostly GR-IX, some transit. OTE: GR-IX only.
	insIfaceRow(t, db, base, 24940, "out", "sfp1-Synapsecom", 500)
	insIfaceRow(t, db, base+300, 24940, "out", "sfp1-Synapsecom", 500)
	insIfaceRow(t, db, base, 24940, "in", "sfp1-Synapsecom", 100)
	insIfaceRow(t, db, base, 13335, "out", "sfp2-GRIX", 900)
	insIfaceRow(t, db, base, 13335, "out", "sfp1-Synapsecom", 300)
	insIfaceRow(t, db, base, 6799, "out", "sfp2-GRIX", 5000)
	// Outside the window — must be ignored.
	insIfaceRow(t, db, base+7200, 6799, "out", "sfp1-Synapsecom", 99999)
	insTimelineName(t, db, base, 24940, "HETZNER-AS")

	res, err := QueryASNUpstreamSplit(context.Background(), db, base, base+3600, 10, "both", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.ASNCount != 3 || res.ASNs[0].ASN != 6799 {
		t.Fatalf("want 3 ASNs with OTE first, got %+v", res.ASNs)
	}
	if res.TotalOut != 7200 || res.TotalIn != 100 {
		t.Fatalf("totals: in=%d out=%d", res.TotalIn, res.TotalOut)
	}

	// Excluding GR-IX (any spelling) leaves only transit bytes; OTE disappears.
	res, err = QueryASNUpstreamSplit(context.Background(), db, base, base+3600, 10, "out", "gr-ix")
	if err != nil {
		t.Fatal(err)
	}
	if res.ASNCount != 2 {
		t.Fatalf("want 2 ASNs after exclusion, got %+v", res.ASNs)
	}
	if res.ASNs[0].ASN != 24940 || res.ASNs[0].BytesOut != 1000 || res.ASNs[0].Name != "HETZNER-AS" {
		t.Fatalf("hetzner row: %+v", res.ASNs[0])
	}
	if res.ASNs[1].ASN != 13335 || res.ASNs[1].BytesOut != 300 || len(res.ASNs[1].Upstreams) != 1 {
		t.Fatalf("cloudflare row: %+v", res.ASNs[1])
	}
	if res.ExcludedOut != 5900 {
		t.Fatalf("excluded out = %d, want 5900", res.ExcludedOut)
	}
	if len(res.PerUpstream) != 1 || res.PerUpstream[0].Iface != "sfp1-Synapsecom" {
		t.Fatalf("per upstream: %+v", res.PerUpstream)
	}

	// topN cut keeps the count of all ASNs.
	res, _ = QueryASNUpstreamSplit(context.Background(), db, base, base+3600, 1, "both", "")
	if len(res.ASNs) != 1 || res.ASNCount != 3 {
		t.Fatalf("topN: len=%d count=%d", len(res.ASNs), res.ASNCount)
	}
}

func TestQueryASNUpstreamSplitCancelled(t *testing.T) {
	db := openRollupDB(t)
	insIfaceRow(t, db, 1_000_000_000, 1, "out", "sfp1-Synapsecom", 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := QueryASNUpstreamSplit(ctx, db, 0, 2_000_000_000, 10, "both", ""); err == nil {
		t.Fatal("cancelled context must return an error")
	}
}
