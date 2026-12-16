package telemetry

import (
	"net"
	"sort"
	"sync"
	"time"

	"argus/internal/flowdir"
	"argus/internal/flowspread"
)

const RingSize = 1440

var Global *Aggregator

type Record struct {
	SrcHost             string
	DstHost             string
	PeerSrcAS           uint32
	PeerDstAS           uint32
	PeerSrcASName       string
	PeerDstASName       string
	Bytes               uint64
	Packets             uint64
	FlowDirection       uint8
	Exporter            string // IP of the exporting router ("" = unknown)
	DstPort             uint16
	InputInterface      uint32
	OutputInterface     uint32
	InputInterfaceName  string
	OutputInterfaceName string
	// DurSec is how long the record covered (router end − start). Its bytes
	// are spread over that many seconds ending at arrival; 0 = a point.
	DurSec int64
}

// ── public types ──────────────────────────────────────────────────────────────

type MinuteBucket struct {
	Ts       int64  `json:"ts"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	FlowsIn  uint64 `json:"flows_in"`
	FlowsOut uint64 `json:"flows_out"`
	PktsIn   uint64 `json:"pkts_in"`
	PktsOut  uint64 `json:"pkts_out"`
}

// ASNStat includes Via — the interface name that carried the most traffic.
type ASNStat struct {
	ASN      uint32 `json:"asn"`
	Name     string `json:"name"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	FlowsIn  uint64 `json:"flows_in"`
	FlowsOut uint64 `json:"flows_out"`
	Via      string `json:"via"` // dominant upstream interface name
}

type PairStat struct {
	SrcASN  uint32 `json:"src_asn"`
	SrcName string `json:"src_name"`
	DstASN  uint32 `json:"dst_asn"`
	DstName string `json:"dst_name"`
	Bytes   uint64 `json:"bytes"`
	Flows   uint64 `json:"flows"`
}

type HostStat struct {
	IP       string `json:"ip"`
	BytesIn  uint64 `json:"bytes_in,omitempty"`
	BytesOut uint64 `json:"bytes_out,omitempty"`
}

type PortStat struct {
	Port  uint16 `json:"port"`
	Count uint64 `json:"count"`
}

type IfaceMinBucket struct {
	Ts       int64  `json:"ts"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	FlowsIn  uint64 `json:"flows_in"`
	FlowsOut uint64 `json:"flows_out"`
}

type IfaceSeries struct {
	Index    uint32           `json:"index"`
	Name     string           `json:"name"`
	Series   []IfaceMinBucket `json:"series"`
	TotalIn  uint64           `json:"total_in"`
	TotalOut uint64           `json:"total_out"`
	FlowsIn  uint64           `json:"flows_in"`
	FlowsOut uint64           `json:"flows_out"`
}

// IfaceSankeyPair is one edge in the interface→ASN Sankey.
type IfaceSankeyPair struct {
	IfaceIdx  uint32 `json:"iface_idx"`
	IfaceName string `json:"iface_name"`
	ASN       uint32 `json:"asn"`
	ASNName   string `json:"asn_name"`
	Bytes     uint64 `json:"bytes"`
	Flows     uint64 `json:"flows"`
	Dir       string `json:"dir"` // "in" or "out"
}

// ── internal types ────────────────────────────────────────────────────────────

type asnMinCount struct {
	name     string
	bytesIn  uint64
	bytesOut uint64
	flowsIn  uint64
	flowsOut uint64
}

type ifaceMinCount struct {
	name     string
	bytesIn  uint64
	bytesOut uint64
	flowsIn  uint64
	flowsOut uint64
}

// ifaceAsnKey identifies a (interface, asn, direction) triplet for sankey.
type ifaceAsnKey struct {
	ifIdx uint32
	asn   uint32
	dir   bool // true=in
}

type ifaceAsnAccum struct {
	ifName  string
	asnName string
	bytes   uint64
	flows   uint64
}

type pairKey struct{ SrcASN, DstASN uint32 }

type pairAccum struct {
	srcName, dstName string
	bytes, flows     uint64
}

// ── Aggregator ────────────────────────────────────────────────────────────────

type Aggregator struct {
	mu     sync.RWMutex
	myASN  uint32
	myName string
	dir    *flowdir.Classifier

	ring      [RingSize]MinuteBucket
	asnRing   [RingSize]map[uint32]*asnMinCount
	ifaceRing [RingSize]map[uint32]*ifaceMinCount

	// asnIface: accumulated per-reset — tracks which interface carries each ASN
	// key: (ifIdx, asn, inbound) → bytes+flows
	asnIface   map[ifaceAsnKey]*ifaceAsnAccum
	ifaceNames map[uint32]string // index → latest seen name

	pairsIn  map[pairKey]*pairAccum
	pairsOut map[pairKey]*pairAccum
	hostsIn  map[string]uint64
	hostsOut map[string]uint64
	ports    map[uint16]uint64

	lastReset time.Time

	// spreadMaxSec caps how far back a record's bytes are spread (see
	// flowspread); 0 = book in the arrival minute.
	spreadMaxSec int64
	// oldestTouched is the oldest minute Ingest changed since the last
	// TakeOldestTouched, so the persister rewrites spread-into minutes too.
	oldestTouched int64
}

// SetSpreadMaxMinutes applies ingest.spread_max_minutes (see config).
func (a *Aggregator) SetSpreadMaxMinutes(m int) {
	a.mu.Lock()
	a.spreadMaxSec = flowspread.MaxSeconds(m)
	a.mu.Unlock()
}

// TakeOldestTouched returns the oldest minute changed since the previous
// call (0 = none) and resets the mark.
func (a *Aggregator) TakeOldestTouched() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.oldestTouched
	a.oldestTouched = 0
	return o
}

// bucketAt returns the ring slot for minute ts, resetting it if it still
// holds an older minute. A slot holding a newer minute (ts fell out of the
// ring) is not used: ok = false. Caller holds a.mu.
func (a *Aggregator) bucketAt(ts int64) (slot int, ok bool) {
	slot = int((ts / 60) % RingSize)
	b := &a.ring[slot]
	if b.Ts == ts {
		return slot, true
	}
	if b.Ts > ts {
		return slot, false
	}
	*b = MinuteBucket{Ts: ts}
	a.asnRing[slot] = make(map[uint32]*asnMinCount)
	a.ifaceRing[slot] = make(map[uint32]*ifaceMinCount)
	return slot, true
}

// Init sets Global. dir is the shared direction classifier (also used by
// flowstore and the batcher); nil means no upstream interfaces configured.
func Init(myASN uint32, myName string, myNets []*net.IPNet, dir *flowdir.Classifier) {
	if dir == nil {
		dir = flowdir.New(nil, myNets)
	}
	a := &Aggregator{
		myASN:      myASN,
		myName:     myName,
		dir:        dir,
		asnIface:   make(map[ifaceAsnKey]*ifaceAsnAccum),
		ifaceNames: make(map[uint32]string),
		pairsIn:    make(map[pairKey]*pairAccum),
		pairsOut:   make(map[pairKey]*pairAccum),
		hostsIn:    make(map[string]uint64),
		hostsOut:   make(map[string]uint64),
		ports:      make(map[uint16]uint64),
		lastReset:  time.Now(),
	}
	for i := range a.asnRing {
		a.asnRing[i] = make(map[uint32]*asnMinCount)
	}
	for i := range a.ifaceRing {
		a.ifaceRing[i] = make(map[uint32]*ifaceMinCount)
	}
	Global = a
}

// ── helpers ───────────────────────────────────────────────────────────────────

func minEpoch(t time.Time) int64 { return (t.Unix() / 60) * 60 }

// classifyDirection delegates to the shared flowdir.Classifier so telemetry and
// flowstore can never diverge on the 3-tier direction logic (see CLAUDE.md rule 7).
func (a *Aggregator) classifyDirection(rec *Record) (inbound, srcInMy, dstInMy bool) {
	r := a.dir.Classify(rec.Exporter, rec.InputInterface, rec.OutputInterface, rec.SrcHost, rec.DstHost, rec.FlowDirection)
	return r.Inbound, r.SrcInMy, r.DstInMy
}

// ── Ingest ────────────────────────────────────────────────────────────────────

func (a *Aggregator) Ingest(rec *Record) {
	now := time.Now()

	inbound, srcInMy, dstInMy := a.classifyDirection(rec)
	Tap.ingest(rec, inbound, srcInMy, dstInMy)

	a.mu.Lock()
	defer a.mu.Unlock()

	asn, asnName := rec.PeerSrcAS, rec.PeerSrcASName
	if !inbound {
		asn, asnName = rec.PeerDstAS, rec.PeerDstASName
	}
	countASN := asn != 0 && asn != a.myASN
	ifIdx := rec.InputInterface
	ifName := rec.InputInterfaceName
	if !inbound {
		ifIdx = rec.OutputInterface
		ifName = rec.OutputInterfaceName
	}
	if ifIdx != 0 && ifName != "" {
		a.ifaceNames[ifIdx] = ifName
	}
	countIface := ifIdx != 0 && a.dir.CountsAsUpstream(rec.Exporter, ifIdx)

	// ── minute rings: throughput, per-ASN, per-upstream-interface ─────────
	// The record's bytes are spread over the minutes it covered; the flow
	// itself is counted once, in its arrival minute (the last part).
	end := now.Unix()
	var buf [flowspread.MaxParts]flowspread.Part
	parts := flowspread.Split(buf[:0], flowspread.Window(end, rec.DurSec, a.spreadMaxSec), end, 60, rec.Bytes, rec.Packets)
	for i, p := range parts {
		slot, ok := a.bucketAt(p.Ts)
		if !ok {
			continue
		}
		if a.oldestTouched == 0 || p.Ts < a.oldestTouched {
			a.oldestTouched = p.Ts
		}
		var flows uint64
		if i == len(parts)-1 {
			flows = 1
		}
		b := &a.ring[slot]
		if inbound {
			b.BytesIn += p.Bytes
			b.FlowsIn += flows
			b.PktsIn += p.Packets
		} else {
			b.BytesOut += p.Bytes
			b.FlowsOut += flows
			b.PktsOut += p.Packets
		}

		if countASN {
			am := a.asnRing[slot]
			c, ok := am[asn]
			if !ok {
				c = &asnMinCount{name: asnName}
				am[asn] = c
			} else if c.name == "" && asnName != "" {
				c.name = asnName
			}
			if inbound {
				c.bytesIn += p.Bytes
				c.flowsIn += flows
			} else {
				c.bytesOut += p.Bytes
				c.flowsOut += flows
			}
		}

		if countIface {
			im := a.ifaceRing[slot]
			ic, ok := im[ifIdx]
			if !ok {
				ic = &ifaceMinCount{name: ifName}
				im[ifIdx] = ic
			} else if ic.name == "" && ifName != "" {
				ic.name = ifName
			}
			if inbound {
				ic.bytesIn += p.Bytes
				ic.flowsIn += flows
			} else {
				ic.bytesOut += p.Bytes
				ic.flowsOut += flows
			}
		}
	}

	if ifIdx != 0 {
		// ASN→Interface mapping (for "via" column and sankey) — all upstream ifaces
		if asn != 0 && asn != a.myASN && a.dir.CountsAsUpstream(rec.Exporter, ifIdx) {
			k := ifaceAsnKey{ifIdx, asn, inbound}
			acc, ok := a.asnIface[k]
			if !ok {
				acc = &ifaceAsnAccum{ifName: ifName, asnName: asnName}
				a.asnIface[k] = acc
			}
			if acc.ifName == "" && ifName != "" {
				acc.ifName = ifName
			}
			if acc.asnName == "" && asnName != "" {
				acc.asnName = asnName
			}
			acc.bytes += rec.Bytes
			acc.flows++
		}
	}

	// ── Sankey pairs ──────────────────────────────────────────────────────
	srcASN, dstASN := rec.PeerSrcAS, rec.PeerDstAS
	srcName, dstName := rec.PeerSrcASName, rec.PeerDstASName
	if inbound && srcASN != 0 && srcASN != a.myASN {
		k := pairKey{srcASN, a.myASN}
		p, ok := a.pairsIn[k]
		if !ok {
			p = &pairAccum{srcName: srcName, dstName: a.myName}
			a.pairsIn[k] = p
		}
		p.bytes += rec.Bytes
		p.flows++
	}
	if !inbound && dstASN != 0 && dstASN != a.myASN {
		k := pairKey{a.myASN, dstASN}
		p, ok := a.pairsOut[k]
		if !ok {
			p = &pairAccum{srcName: a.myName, dstName: dstName}
			a.pairsOut[k] = p
		}
		p.bytes += rec.Bytes
		p.flows++
	}

	// ── Top hosts ─────────────────────────────────────────────────────────
	if inbound {
		if len(a.hostsIn) < 50000 {
			a.hostsIn[rec.DstHost] += rec.Bytes
		}
	} else {
		if len(a.hostsOut) < 50000 {
			a.hostsOut[rec.SrcHost] += rec.Bytes
		}
	}

	// ── Port heatmap ──────────────────────────────────────────────────────
	if rec.DstPort != 0 {
		a.ports[rec.DstPort]++
	}
}

// ── ResetAccumulators ─────────────────────────────────────────────────────────

func (a *Aggregator) ResetAccumulators() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pairsIn = make(map[pairKey]*pairAccum)
	a.pairsOut = make(map[pairKey]*pairAccum)
	a.hostsIn = make(map[string]uint64)
	a.hostsOut = make(map[string]uint64)
	a.ports = make(map[uint16]uint64)
	a.asnIface = make(map[ifaceAsnKey]*ifaceAsnAccum)
	a.lastReset = time.Now()
}

// AccumulatorsSince reports when the reset-scoped accumulators (pairs, hosts,
// ports, ASN→interface split) last started — normally local midnight.
func (a *Aggregator) AccumulatorsSince() time.Time {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.lastReset
}

// ── Query methods ─────────────────────────────────────────────────────────────

func (a *Aggregator) QueryTimeSeries(minutes int) []MinuteBucket {
	if minutes > RingSize {
		minutes = RingSize
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	cutoff := minEpoch(time.Now()) - int64(minutes-1)*60
	result := make([]MinuteBucket, 0, minutes)
	for i := 0; i < RingSize; i++ {
		if a.ring[i].Ts >= cutoff {
			result = append(result, a.ring[i])
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Ts < result[j].Ts })
	return result
}

// dominantIface returns the interface name that carried the most bytes for
// a given ASN in the given direction. Used to populate ASNStat.Via.
func (a *Aggregator) dominantIface(asn uint32, inbound bool) string {
	var best string
	var bestBytes uint64
	for k, v := range a.asnIface {
		if k.asn == asn && k.dir == inbound && v.bytes > bestBytes {
			bestBytes = v.bytes
			best = v.ifName
			if best == "" {
				best = a.ifaceNames[k.ifIdx]
			}
		}
	}
	return best
}

func (a *Aggregator) QueryTopASN(n, minutes int) (topIn, topOut []ASNStat) {
	if minutes > RingSize {
		minutes = RingSize
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	cutoff := minEpoch(time.Now()) - int64(minutes)*60
	merged := make(map[uint32]*ASNStat, 256)
	for slot := 0; slot < RingSize; slot++ {
		if a.ring[slot].Ts < cutoff {
			continue
		}
		for asn, c := range a.asnRing[slot] {
			s, ok := merged[asn]
			if !ok {
				s = &ASNStat{ASN: asn, Name: c.name}
				merged[asn] = s
			}
			s.BytesIn += c.bytesIn
			s.BytesOut += c.bytesOut
			s.FlowsIn += c.flowsIn
			s.FlowsOut += c.flowsOut
			if s.Name == "" && c.name != "" {
				s.Name = c.name
			}
		}
	}

	all := make([]ASNStat, 0, len(merged))
	for _, s := range merged {
		all = append(all, *s)
	}

	in := make([]ASNStat, len(all))
	copy(in, all)
	sort.Slice(in, func(i, j int) bool { return in[i].BytesIn > in[j].BytesIn })
	if len(in) > n {
		in = in[:n]
	}
	for i := range in {
		in[i].Via = a.dominantIface(in[i].ASN, true)
	}

	out := make([]ASNStat, len(all))
	copy(out, all)
	sort.Slice(out, func(i, j int) bool { return out[i].BytesOut > out[j].BytesOut })
	if len(out) > n {
		out = out[:n]
	}
	for i := range out {
		out[i].Via = a.dominantIface(out[i].ASN, false)
	}

	return in, out
}

// QueryInterfaces returns per-upstream-interface time-series.
// Only returns upstream interfaces (see flowdir.Classifier.CountsAsUpstream).
func (a *Aggregator) QueryInterfaces(minutes int) []IfaceSeries {
	if minutes > RingSize {
		minutes = RingSize
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	cutoff := minEpoch(time.Now()) - int64(minutes-1)*60
	type bucketKey struct {
		idx uint32
		ts  int64
	}
	buckets := make(map[bucketKey]*IfaceMinBucket)
	totals := make(map[uint32]*IfaceSeries)

	for slot := 0; slot < RingSize; slot++ {
		slotTs := a.ring[slot].Ts
		if slotTs < cutoff || slotTs == 0 {
			continue
		}
		for idx, ic := range a.ifaceRing[slot] {
			k := bucketKey{idx, slotTs}
			if _, ok := buckets[k]; !ok {
				buckets[k] = &IfaceMinBucket{Ts: slotTs}
			}
			bkt := buckets[k]
			bkt.BytesIn += ic.bytesIn
			bkt.BytesOut += ic.bytesOut
			bkt.FlowsIn += ic.flowsIn
			bkt.FlowsOut += ic.flowsOut
			if totals[idx] == nil {
				totals[idx] = &IfaceSeries{Index: idx}
			}
			totals[idx].TotalIn += ic.bytesIn
			totals[idx].TotalOut += ic.bytesOut
			totals[idx].FlowsIn += ic.flowsIn
			totals[idx].FlowsOut += ic.flowsOut
			// Resolve name: prefer ifaceNames (populated from live flows)
			if totals[idx].Name == "" {
				if ic.name != "" {
					totals[idx].Name = ic.name
				} else if n, ok := a.ifaceNames[idx]; ok {
					totals[idx].Name = n
				}
			}
		}
	}

	result := make([]IfaceSeries, 0, len(totals))
	for idx, tot := range totals {
		series := make([]IfaceMinBucket, 0, minutes)
		for k, bkt := range buckets {
			if k.idx == idx {
				series = append(series, *bkt)
			}
		}
		sort.Slice(series, func(i, j int) bool { return series[i].Ts < series[j].Ts })
		result = append(result, IfaceSeries{
			Index: idx, Name: tot.Name, Series: series,
			TotalIn: tot.TotalIn, TotalOut: tot.TotalOut,
			FlowsIn: tot.FlowsIn, FlowsOut: tot.FlowsOut,
		})
	}
	sort.Slice(result, func(i, j int) bool {
		return (result[i].TotalIn + result[i].TotalOut) > (result[j].TotalIn + result[j].TotalOut)
	})
	return result
}

// QueryIfaceASNSankey returns interface→ASN pairs for inbound and outbound.
// This drives the "which upstream carries which ASN" Sankey in the Upstreams tab.
func (a *Aggregator) QueryIfaceASNSankey(limit int) (sankeyIn, sankeyOut []IfaceSankeyPair) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	for k, v := range a.asnIface {
		name := v.ifName
		if name == "" {
			name = a.ifaceNames[k.ifIdx]
		}
		pair := IfaceSankeyPair{
			IfaceIdx: k.ifIdx, IfaceName: name,
			ASN: k.asn, ASNName: v.asnName,
			Bytes: v.bytes, Flows: v.flows,
		}
		if k.dir {
			pair.Dir = "in"
			sankeyIn = append(sankeyIn, pair)
		} else {
			pair.Dir = "out"
			sankeyOut = append(sankeyOut, pair)
		}
	}

	sort.Slice(sankeyIn, func(i, j int) bool { return sankeyIn[i].Bytes > sankeyIn[j].Bytes })
	if len(sankeyIn) > limit {
		sankeyIn = sankeyIn[:limit]
	}
	sort.Slice(sankeyOut, func(i, j int) bool { return sankeyOut[i].Bytes > sankeyOut[j].Bytes })
	if len(sankeyOut) > limit {
		sankeyOut = sankeyOut[:limit]
	}
	return
}

func (a *Aggregator) QuerySankey(limit int) (sankeyIn, sankeyOut []PairStat) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	in := make([]PairStat, 0, len(a.pairsIn))
	for k, v := range a.pairsIn {
		in = append(in, PairStat{k.SrcASN, v.srcName, k.DstASN, v.dstName, v.bytes, v.flows})
	}
	sort.Slice(in, func(i, j int) bool { return in[i].Bytes > in[j].Bytes })
	if len(in) > limit {
		in = in[:limit]
	}
	out := make([]PairStat, 0, len(a.pairsOut))
	for k, v := range a.pairsOut {
		out = append(out, PairStat{k.SrcASN, v.srcName, k.DstASN, v.dstName, v.bytes, v.flows})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	if len(out) > limit {
		out = out[:limit]
	}
	return in, out
}

func (a *Aggregator) QueryTopHosts(n int) (topIn, topOut []HostStat) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	in := make([]HostStat, 0, len(a.hostsIn))
	for ip, b := range a.hostsIn {
		in = append(in, HostStat{IP: ip, BytesIn: b})
	}
	sort.Slice(in, func(i, j int) bool { return in[i].BytesIn > in[j].BytesIn })
	if len(in) > n {
		in = in[:n]
	}
	out := make([]HostStat, 0, len(a.hostsOut))
	for ip, b := range a.hostsOut {
		out = append(out, HostStat{IP: ip, BytesOut: b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BytesOut > out[j].BytesOut })
	if len(out) > n {
		out = out[:n]
	}
	return in, out
}

func (a *Aggregator) QueryPorts(n int) []PortStat {
	a.mu.RLock()
	defer a.mu.RUnlock()
	list := make([]PortStat, 0, len(a.ports))
	for port, count := range a.ports {
		list = append(list, PortStat{Port: port, Count: count})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	if len(list) > n {
		list = list[:n]
	}
	return list
}

// ── Snapshot ──────────────────────────────────────────────────────────────────

type SnapshotData struct {
	TopASNIn    []ASNStat      `json:"asn_in"`
	TopASNOut   []ASNStat      `json:"asn_out"`
	TimeSeries  []MinuteBucket `json:"timeseries"`
	SankeyIn    []PairStat     `json:"sankey_in"`
	SankeyOut   []PairStat     `json:"sankey_out"`
	TopHostsIn  []HostStat     `json:"hosts_in"`
	TopHostsOut []HostStat     `json:"hosts_out"`
	TopPorts    []PortStat     `json:"ports"`
	Interfaces  []IfaceSeries  `json:"interfaces"`
}

func (a *Aggregator) BuildSnapshot(minutes int) SnapshotData {
	topIn, topOut := a.QueryTopASN(100, minutes)
	sankeyIn, sankeyOut := a.QuerySankey(100)
	hostsIn, hostsOut := a.QueryTopHosts(100)
	return SnapshotData{
		TopASNIn: topIn, TopASNOut: topOut,
		TimeSeries: a.QueryTimeSeries(minutes),
		SankeyIn:   sankeyIn, SankeyOut: sankeyOut,
		TopHostsIn: hostsIn, TopHostsOut: hostsOut,
		TopPorts:   a.QueryPorts(100),
		Interfaces: a.QueryInterfaces(minutes),
	}
}
