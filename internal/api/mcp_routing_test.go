package api

import (
	"testing"

	"argus/internal/pathfinder"
)

func TestFastestPath(t *testing.T) {
	paths := []pathfinder.RouteSummary{
		{Upstream: "Synapsecom", Active: true, RTTms: 12.5},
		{Upstream: "GR-IX", RTTms: 3.1},
		{Upstream: "dead", RTTms: 1.0, RTTLoss: 100},
		{Upstream: "err", RTTms: 0.5, RTTError: "timeout"},
		{Upstream: "unprobed"},
	}
	f := fastestPath(paths)
	if f == nil || f.Upstream != "GR-IX" {
		t.Fatalf("fastest = %+v, want GR-IX", f)
	}
	if fastestPath(paths[2:]) != nil {
		t.Fatal("no usable reply must give nil")
	}
}

func TestPct(t *testing.T) {
	if pct(1, 3) != 33.33 || pct(5, 0) != 0 || pct(2, 2) != 100 {
		t.Fatalf("pct: %v %v %v", pct(1, 3), pct(5, 0), pct(2, 2))
	}
}
