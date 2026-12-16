package api

import (
	"testing"
	"time"
)

func TestMCPTopASNsWindow(t *testing.T) {
	now := time.Date(2026, 12, 16, 13, 30, 0, 0, time.UTC)
	midnight := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC).Unix()

	since, until := mcpTopASNsWindow(now, 24)
	if until != now.Unix() || since != now.Unix()-24*3600 {
		t.Fatalf("24h: %d..%d", since, until)
	}
	since, until = mcpTopASNsWindow(now, 48)
	if until != now.Unix() || since != now.Unix()-48*3600 {
		t.Fatalf("48h: %d..%d", since, until)
	}
	// Above 48h: whole UTC days ending today 00:00, rounded up.
	since, until = mcpTopASNsWindow(now, 720)
	if until != midnight || since != midnight-30*86400 {
		t.Fatalf("720h: %d..%d", since, until)
	}
	since, until = mcpTopASNsWindow(now, 49)
	if until != midnight || since != midnight-3*86400 {
		t.Fatalf("49h: %d..%d", since, until)
	}
}
