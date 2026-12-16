package flowspread

import "testing"

func sum(ps []Part) (b, p uint64) {
	for _, x := range ps {
		b += x.Bytes
		p += x.Packets
	}
	return
}

func TestSplitPointInTime(t *testing.T) {
	var buf [MaxParts]Part
	got := Split(buf[:0], 1000, 1000, 60, 500, 5)
	if len(got) != 1 || got[0].Ts != 960 || got[0].Bytes != 500 || got[0].Packets != 5 {
		t.Fatalf("got %+v", got)
	}
	// Inside one bucket: still one part.
	got = Split(buf[:0], 965, 1010, 60, 500, 5)
	if len(got) != 1 || got[0].Ts != 960 {
		t.Fatalf("got %+v", got)
	}
}

func TestSplitEvenOverThirtyMinutes(t *testing.T) {
	// The 2026-12-16 04:42 case: 108 GB over a 30-minute active timeout.
	const bytes = 108_000_000_000
	end := int64(1797388920) // 04:42:00 local, minute-aligned
	start := Window(end, 1800, 3600)
	var buf [MaxParts]Part
	got := Split(buf[:0], start, end, 60, bytes, 72_000_000)
	if len(got) != 31 { // 30 full minutes + the (empty-length) arrival minute
		t.Fatalf("parts = %d, want 31", len(got))
	}
	b, p := sum(got)
	if b != bytes || p != 72_000_000 {
		t.Fatalf("sum = %d/%d", b, p)
	}
	for _, x := range got[:30] {
		if x.Bytes != bytes/30 {
			t.Fatalf("minute %d got %d, want %d", x.Ts, x.Bytes, bytes/30)
		}
	}
	if got[0].Ts != end-1800 || got[30].Ts != end {
		t.Fatalf("range %d..%d", got[0].Ts, got[30].Ts)
	}
}

func TestSplitPartialEdges(t *testing.T) {
	// [30, 150] over 60s buckets: 30s in [0,60), 60s in [60,120), 30s in [120,180).
	var buf [MaxParts]Part
	got := Split(buf[:0], 30, 150, 60, 1200, 12)
	want := []Part{{0, 300, 3}, {60, 600, 6}, {120, 300, 3}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("part %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestSplitRemainderAndCaps(t *testing.T) {
	var buf [MaxParts]Part
	got := Split(buf[:0], 0, 180, 60, 1000, 7)
	if b, p := sum(got); b != 1000 || p != 7 {
		t.Fatalf("sum %d/%d", b, p)
	}
	// A window longer than MaxParts buckets keeps the newest ones.
	got = Split(buf[:0], 0, 600*60, 60, 1<<40, 1)
	if len(got) != MaxParts || got[len(got)-1].Ts != 600*60 {
		t.Fatalf("len %d last %+v", len(got), got[len(got)-1])
	}
	if b, _ := sum(got); b != 1<<40 {
		t.Fatalf("sum %d", b)
	}
	// Window clamps.
	if s := Window(1000, 5000, 600); s != 400 {
		t.Fatalf("Window clamp = %d", s)
	}
	if s := Window(1000, -5, 600); s != 1000 {
		t.Fatalf("Window negative = %d", s)
	}
	if s := Window(1000, 5000, -1); s != -4000 {
		t.Fatalf("Window unlimited = %d", s)
	}
	// Huge byte counts don't overflow.
	got = Split(buf[:0], 0, 120, 60, ^uint64(0), 0)
	if b, _ := sum(got); b != ^uint64(0) {
		t.Fatalf("overflow sum %d", b)
	}
}

func TestSplitFiveMinuteSteps(t *testing.T) {
	var buf [MaxParts]Part
	got := Split(buf[:0], 300-150, 900, 300, 750, 0) // 150s, 300s, 300s, 0s
	if len(got) != 4 || got[0].Ts != 0 || got[0].Bytes != 150 || got[1].Bytes != 300 || got[3].Ts != 900 {
		t.Fatalf("got %+v", got)
	}
}
