package flow

import (
	"testing"
	"time"
)

func TestFlowDurSec(t *testing.T) {
	t0 := time.Unix(1797387120, 0)
	cases := []struct {
		start, end time.Time
		want       int64
	}{
		{t0, t0.Add(30 * time.Minute), 1800},
		{t0, t0, 0},
		{t0.Add(time.Minute), t0, 0}, // end before start (router clock oddity)
		{time.Time{}, t0, 0},
	}
	for i, c := range cases {
		if got := flowDurSec(&FlowRecord{TimestampStart: c.start, TimestampEnd: c.end}); got != c.want {
			t.Fatalf("case %d: got %d want %d", i, got, c.want)
		}
	}
}
