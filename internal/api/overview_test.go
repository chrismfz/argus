package api

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"argus/internal/alerter"
	"argus/internal/bgpstate"
	"argus/internal/config"
)

func TestParseOvRange(t *testing.T) {
	for in, want := range map[string]string{"1h": "1h", "7d": "7d", "30d": "30d", "": "24h", "bogus": "24h"} {
		if got := parseOvRange(in).Key; got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestOvBucket(t *testing.T) {
	// 3 points of 600s from 1200; samples per minute, bytes → bps averaged over the step.
	ts := []int64{600, 1200, 1260, 1800, 2400, 3000}
	by := []uint64{999, 600, 150, 75, 30, 999} // 600 is before start, 3000 after the last point
	got := ovBucket(1200, 600, 3, ts, by)
	want := []int64{(600 + 150) * 8 / 600, 75 * 8 / 600, 30 * 8 / 600}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestOvUplinkSel(t *testing.T) {
	// Configured names win over ifindexes.
	cfg := &config.Config{UpstreamInterfaces: []uint32{2}}
	cfg.Overview.Uplinks = []config.OverviewUplink{{Iface: "sfp1", Kind: "Transit"}, {Iface: "sfp2", Kind: "ix"}}
	sel := newOvUplinkSel(cfg)
	if _, ok := sel.pick(9, "sfp2"); !ok {
		t.Error("configured name not picked")
	}
	if _, ok := sel.pick(2, "wg0"); ok {
		t.Error("unconfigured name picked although names are configured")
	}
	if k := sel.kinds(); k["sfp1"] != "transit" || k["sfp2"] != "ix" {
		t.Errorf("kinds %v", k)
	}

	// Ifindexes only.
	sel = newOvUplinkSel(&config.Config{UpstreamInterfaces: []uint32{2}})
	if _, ok := sel.pick(2, "x"); !ok {
		t.Error("upstream index not picked")
	}
	if _, ok := sel.pick(3, "y"); ok {
		t.Error("non-upstream index picked")
	}
	// Nothing configured: everything.
	if _, ok := newOvUplinkSel(&config.Config{}).pick(7, "z"); !ok {
		t.Error("unconfigured: should pick all")
	}
}

func TestOvCollapseAlerts(t *testing.T) {
	at := time.Unix(1_000_020, 0)
	var rows []alerter.AlertEventRow
	for i := 0; i < 5; i++ {
		rows = append(rows, alerter.AlertEventRow{FiredAt: at, Source: "bgp", Severity: "info", Title: "up"})
	}
	rows = append(rows, alerter.AlertEventRow{FiredAt: at, Source: "detection", Severity: "warning", Title: "scan"})
	got := ovCollapseAlerts(rows)
	if len(got) != 2 {
		t.Fatalf("got %d events: %+v", len(got), got)
	}
	if got[0].Title != "5 bgp alerts" || got[1].Title != "scan" {
		t.Errorf("titles %q %q", got[0].Title, got[1].Title)
	}
}

func TestShortASName(t *testing.T) {
	for in, want := range map[string]string{
		"Facebook, Inc.": "Facebook", "Hetzner Online GmbH": "Hetzner Online", "OTEnet S.A.": "OTEnet", "Cloudflare": "Cloudflare",
	} {
		if got := shortASName(in); got != want {
			t.Errorf("%q → %q want %q", in, got, want)
		}
	}
}

func TestOvInsights(t *testing.T) {
	kinds := map[string]string{"t": "transit", "x": "ix"}
	up := func(tr, ix uint64) []mcpUpstreamShare {
		return []mcpUpstreamShare{{Iface: "t", BytesOut: tr}, {Iface: "x", BytesOut: ix}}
	}
	asns := []mcpTopASN{
		// transit-only, no direct path → peering candidate; far side 3356
		{ASN: 32934, Name: "Facebook, Inc.", GBPerDay: 96, Upstreams: up(100, 0),
			Route: &mcpRouteHint{Prefixes: 170, MinHops: 4, ASPath: []uint32{1, 8280, 3356, 32934}}},
		// transit-only, also behind 3356
		{ASN: 24940, Name: "Hetzner Online GmbH", GBPerDay: 38, Upstreams: up(100, 0),
			Route: &mcpRouteHint{Prefixes: 94, MinHops: 4, ASPath: []uint32{1, 8280, 3356, 24940}}},
		// direct session up but via transit → check
		{ASN: 13335, Name: "Cloudflare", GBPerDay: 85, Upstreams: up(97, 3),
			Route: &mcpRouteHint{Prefixes: 2693, MinHops: 2, Transits: map[string]int{"GR-IX": 636}}},
		// mostly IX → nothing
		{ASN: 6799, Name: "OTEnet S.A.", GBPerDay: 363, Upstreams: up(0, 100)},
		// below the GB/day floor → nothing
		{ASN: 64500, Name: "Tiny", GBPerDay: 2, Upstreams: up(100, 0)},
	}
	sessions := []bgpstate.SessionStatus{{Name: "CLOUDFLARE-IPv4-1", RemoteAS: 13335, Established: true}}
	got := ovInsights(asns, kinds, sessions, ovInsightThresholds{MinGBPerDay: 10, TransitSharePct: 90},
		func(asn uint32) string { return map[uint32]string{3356: "Level 3 Parent, LLC"}[asn] })

	if len(got) != 4 {
		t.Fatalf("want 4 insights, got %d: %+v", len(got), got)
	}
	// Sorted by GB/day: path (134) > Facebook (96) > Cloudflare (85) > Hetzner (38).
	if got[0].Kind != "path" || got[0].ASN != 3356 || !strings.Contains(got[0].Title, "AS8280 → AS3356 Level 3 Parent") {
		t.Errorf("path insight: %+v", got[0])
	}
	if got[1].Kind != "peering" || got[1].ASN != 32934 {
		t.Errorf("peering insight: %+v", got[1])
	}
	if got[2].Kind != "check" || got[2].ASN != 13335 || !strings.Contains(got[2].Body, "CLOUDFLARE-IPv4-1") {
		t.Errorf("check insight: %+v", got[2])
	}

	// Without uplink kinds there is nothing to judge transit by.
	if n := len(ovInsights(asns, nil, nil, ovInsightThresholds{10, 90}, func(uint32) string { return "" })); n != 0 {
		t.Errorf("no kinds: %d insights", n)
	}
}

func TestOvCached(t *testing.T) {
	key := "test|" + t.Name()
	var calls atomic.Int32
	compute := func() (map[string]any, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return map[string]any{"v": 1}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); ovCached(key, time.Minute, compute) }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Errorf("concurrent callers computed %d times", calls.Load())
	}
	// Errors are not cached.
	ekey := key + "|err"
	fail := func() (map[string]any, error) { calls.Add(1); return nil, errors.New("x") }
	ovCached(ekey, time.Minute, fail)
	if _, _, err := ovCached(ekey, time.Minute, fail); err == nil || calls.Load() != 3 {
		t.Errorf("error cached? err=%v calls=%d", err, calls.Load())
	}
}
