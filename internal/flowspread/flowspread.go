// Package flowspread books a flow record's bytes over the time it covered
// instead of the moment it was exported.
//
// A router exports a long flow only when it ends or when its active timeout
// fires (30 minutes on RouterOS and most others). Booking the whole record in
// its arrival minute turned one 30-minute transfer at ~480 Mbps into a single
// minute of 108 GB, a "14 Gbps" spike on a 1G port. Split spreads the bytes
// evenly across every bucket the flow overlapped.
//
// The window is anchored on our own clock: a record that lasted d seconds and
// arrived at end covers [end-d, end]. The router's absolute timestamps are not
// used, so clock skew between router and argus cannot push bytes into the
// future or into minutes that were already pruned.
package flowspread

import "math/bits"

// MaxParts bounds the buckets one record can be split into, so callers can
// keep the result in a fixed-size stack buffer.
const MaxParts = 64

// Part is one bucket's share of a flow.
type Part struct {
	Ts      int64 // bucket start (multiple of step)
	Bytes   uint64
	Packets uint64
}

// Window is the time a flow covered on our clock, clamped to maxSec.
// durSec <= 0 (or a record with no usable start) means a point in time.
func Window(end, durSec, maxSec int64) (start int64) {
	if durSec < 0 {
		durSec = 0
	}
	if maxSec >= 0 && durSec > maxSec {
		durSec = maxSec
	}
	return end - durSec
}

// Split divides bytes and packets over the step-second buckets that
// [start, end] overlaps, in proportion to the overlap. The shares always add
// up to the inputs exactly: rounding remainders go to the last bucket (the
// arrival one). The result is appended to dst[:0]; at most MaxParts buckets
// are used, and a longer window is shortened from its oldest end.
func Split(dst []Part, start, end, step int64, bytes, packets uint64) []Part {
	dst = dst[:0]
	if step <= 0 {
		step = 60
	}
	if start > end {
		start = end
	}
	last := floorDiv(end, step) * step
	if min := last - int64(MaxParts-1)*step; start < min {
		start = min
	}
	first := floorDiv(start, step) * step
	if first == last || start == end {
		return append(dst, Part{Ts: last, Bytes: bytes, Packets: packets})
	}

	total := uint64(end - start)
	var gotB, gotP uint64
	for ts := first; ts < last; ts += step {
		lo, hi := ts, ts+step
		if lo < start {
			lo = start
		}
		ov := uint64(hi - lo)
		b, p := mulDiv(bytes, ov, total), mulDiv(packets, ov, total)
		gotB += b
		gotP += p
		dst = append(dst, Part{Ts: ts, Bytes: b, Packets: p})
	}
	return append(dst, Part{Ts: last, Bytes: bytes - gotB, Packets: packets - gotP})
}

// mulDiv returns v*num/den without overflowing; num <= den.
func mulDiv(v, num, den uint64) uint64 {
	hi, lo := bits.Mul64(v, num)
	q, _ := bits.Div64(hi, lo, den)
	return q
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// MaxSeconds turns the ingest.spread_max_minutes knob into Window's maxSec:
// 1 (or 0) = no spreading, negative = no limit.
func MaxSeconds(minutes int) int64 {
	switch {
	case minutes < 0:
		return -1
	case minutes <= 1:
		return 0
	}
	return int64(minutes) * 60
}
