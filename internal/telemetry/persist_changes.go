package telemetry

import (
	"database/sql"

	"argus/internal/sqlite"
)

// ── Incremental ring persistence ──────────────────────────────────────────────
//
// Minutes at or after flushedFrom have not been written since they last
// changed, so every row in them is written. Older minutes are on disk; flows
// spread back into them (flowspread) mark only the keys they changed, and only
// those rows are rewritten. Rewriting whole minutes instead meant ~30 minutes
// × ~1,300 ASN rows per 5-min flush, about 7× the write volume.

type minuteASN struct {
	ts  int64
	asn uint32
}

type minuteIface struct {
	ts  int64
	idx uint32
}

type asnRowP struct {
	ts                int64
	asn               uint32
	name              string
	bytesIn, bytesOut uint64
	flowsIn, flowsOut uint64
}

type ifaceRowP struct {
	ts                int64
	idx               uint32
	name              string
	bytesIn, bytesOut uint64
	flowsIn, flowsOut uint64
}

// persistSet is one flush's rows, copied out under the lock.
type persistSet struct {
	prevFrom int64
	ring     []MinuteBucket
	asn      []asnRowP
	iface    []ifaceRowP
}

func (p *persistSet) rows() int { return len(p.ring) + len(p.asn) + len(p.iface) }

// SetFlushedFrom sets the first minute not yet on disk. The scheduler sets it
// after the warm-up, before ingest starts.
func (a *Aggregator) SetFlushedFrom(ts int64) {
	a.mu.Lock()
	a.flushedFrom = ts
	a.mu.Unlock()
}

// markDirty records a change to an already-persisted minute. Caller holds a.mu.
func (a *Aggregator) markDirty(ts int64, asn uint32, countASN bool, ifIdx uint32, countIface bool) {
	if ts >= a.flushedFrom {
		return
	}
	if a.dirtyMin == nil {
		a.dirtyMin = make(map[int64]struct{})
		a.dirtyASN = make(map[minuteASN]struct{})
		a.dirtyIface = make(map[minuteIface]struct{})
	}
	a.dirtyMin[ts] = struct{}{}
	if countASN {
		a.dirtyASN[minuteASN{ts, asn}] = struct{}{}
	}
	if countIface {
		a.dirtyIface[minuteIface{ts, ifIdx}] = struct{}{}
	}
}

// collectForPersist copies out every row that changed since the last flush
// and moves flushedFrom to start (the current minute). Holding the write lock
// for the copy is what makes it safe: a change landing after it either is at
// or after start, or marks its key dirty for the next flush.
func (a *Aggregator) collectForPersist(start int64) persistSet {
	a.mu.Lock()
	defer a.mu.Unlock()
	ps := persistSet{prevFrom: a.flushedFrom}
	from := a.flushedFrom

	for slot := 0; slot < RingSize; slot++ {
		b := a.ring[slot]
		if b.Ts == 0 {
			continue
		}
		whole := b.Ts >= from
		if whole {
			ps.ring = append(ps.ring, b)
		} else if _, ok := a.dirtyMin[b.Ts]; ok {
			ps.ring = append(ps.ring, b)
		}
		if !whole {
			continue
		}
		for asn, c := range a.asnRing[slot] {
			if c.bytesIn == 0 && c.bytesOut == 0 {
				continue
			}
			ps.asn = append(ps.asn, asnRowP{b.Ts, asn, c.name, c.bytesIn, c.bytesOut, c.flowsIn, c.flowsOut})
		}
		for idx, c := range a.ifaceRing[slot] {
			if c.bytesIn == 0 && c.bytesOut == 0 {
				continue
			}
			ps.iface = append(ps.iface, ifaceRowP{b.Ts, idx, c.name, c.bytesIn, c.bytesOut, c.flowsIn, c.flowsOut})
		}
	}
	for k := range a.dirtyASN {
		slot := int((k.ts / 60) % RingSize)
		if a.ring[slot].Ts != k.ts {
			continue // rotated out of the ring
		}
		if c := a.asnRing[slot][k.asn]; c != nil {
			ps.asn = append(ps.asn, asnRowP{k.ts, k.asn, c.name, c.bytesIn, c.bytesOut, c.flowsIn, c.flowsOut})
		}
	}
	for k := range a.dirtyIface {
		slot := int((k.ts / 60) % RingSize)
		if a.ring[slot].Ts != k.ts {
			continue
		}
		if c := a.ifaceRing[slot][k.idx]; c != nil {
			ps.iface = append(ps.iface, ifaceRowP{k.ts, k.idx, c.name, c.bytesIn, c.bytesOut, c.flowsIn, c.flowsOut})
		}
	}

	a.dirtyMin, a.dirtyASN, a.dirtyIface = nil, nil, nil
	if start > a.flushedFrom {
		a.flushedFrom = start
	}
	return ps
}

// requeue puts a failed flush's rows back: the minutes it covered whole are
// whole again, the older keys dirty again.
func (a *Aggregator) requeue(ps persistSet) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ps.prevFrom < a.flushedFrom {
		a.flushedFrom = ps.prevFrom
	}
	for _, b := range ps.ring {
		a.markDirty(b.Ts, 0, false, 0, false)
	}
	for _, r := range ps.asn {
		a.markDirty(r.ts, r.asn, true, 0, false)
	}
	for _, r := range ps.iface {
		a.markDirty(r.ts, 0, false, r.idx, true)
	}
}

// PersistChanges writes the ring rows that changed since the previous call,
// in storage.write_batch_rows transactions. On failure the rows are queued
// again for the next call. It returns how many rows it wrote.
func PersistChanges(db *sql.DB, start int64, batch int) (int, error) {
	if Global == nil {
		return 0, nil
	}
	ps := Global.collectForPersist(start)
	if ps.rows() == 0 {
		return 0, nil
	}
	if err := writePersistSet(db, ps, batch); err != nil {
		Global.requeue(ps)
		return 0, err
	}
	return ps.rows(), nil
}

func writePersistSet(db *sql.DB, ps persistSet, batch int) error {
	w := sqlite.NewBatchWriter(db, `
		INSERT OR REPLACE INTO telemetry_buckets
			(ts, bytes_in, bytes_out, flows_in, flows_out, pkts_in, pkts_out)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, batch)
	for _, b := range ps.ring {
		if err := w.Add(b.Ts, b.BytesIn, b.BytesOut, b.FlowsIn, b.FlowsOut, b.PktsIn, b.PktsOut); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	w = sqlite.NewBatchWriter(db, `
		INSERT OR REPLACE INTO telemetry_asn_buckets
			(ts, asn, name, bytes_in, bytes_out, flows_in, flows_out)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, batch)
	for _, r := range ps.asn {
		if err := w.Add(r.ts, r.asn, r.name, r.bytesIn, r.bytesOut, r.flowsIn, r.flowsOut); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	w = sqlite.NewBatchWriter(db, `
		INSERT OR REPLACE INTO telemetry_iface_buckets
			(ts, iface_idx, name, bytes_in, bytes_out, flows_in, flows_out)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, batch)
	for _, r := range ps.iface {
		if err := w.Add(r.ts, r.idx, r.name, r.bytesIn, r.bytesOut, r.flowsIn, r.flowsOut); err != nil {
			return err
		}
	}
	return w.Flush()
}
