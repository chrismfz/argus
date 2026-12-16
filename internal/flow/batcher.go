package flow

import (
	"net"
	"sync"
	"time"

	"argus/internal/bgp"
	"argus/internal/enrich"
	"argus/internal/flowdir"
	"argus/internal/flowlog"
	"argus/internal/flowstore"
	"argus/internal/mailwatch"
	"argus/internal/telemetry"
	"github.com/yl2chen/cidranger"
)

// FlowEnricher enriches FlowRecords (GeoIP, BGP, interfaces) and feeds
// the telemetry aggregator. ClickHouse has been removed — telemetry ring
// buffers replace it for all monitoring purposes.
type FlowEnricher struct {
	batchSize   int
	flushEvery  time.Duration
	ranger      cidranger.Ranger
	geo         *enrich.GeoIP
	ifNames     *enrich.IFNameCache
	dir         *flowdir.Classifier // for the flow-log direction column (may be nil)
	storeASPath bool
	mail        *mailwatch.Tracker // outbound mail memory (may be nil)

	mu       sync.Mutex
	buffer   []*FlowRecord
	flushing bool

	ticker *time.Ticker
	done   chan struct{}
}

func NewInsertFlowBatcher(
	_ interface{}, // formerly clickhouse.Inserter — kept for call-site compatibility
	batchSize int,
	flushEvery time.Duration,
	ranger cidranger.Ranger,
	ifNames *enrich.IFNameCache,
	storeASPath bool,
	geo *enrich.GeoIP,
	dir *flowdir.Classifier,
) *FlowEnricher {
	b := &FlowEnricher{
		batchSize:   batchSize,
		flushEvery:  flushEvery,
		ranger:      ranger,
		geo:         geo,
		ifNames:     ifNames,
		dir:         dir,
		storeASPath: storeASPath,
		buffer:      make([]*FlowRecord, 0, batchSize),
		ticker:      time.NewTicker(flushEvery),
		done:        make(chan struct{}),
	}
	go b.loop()
	return b
}

// SetMailWatch attaches the outbound mail tracker. Call before flows arrive.
func (b *FlowEnricher) SetMailWatch(t *mailwatch.Tracker) { b.mail = t }

func (b *FlowEnricher) Add(rec *FlowRecord) {
	b.mu.Lock()
	b.buffer = append(b.buffer, rec)
	full := len(b.buffer) >= b.batchSize
	b.mu.Unlock()
	if full {
		b.triggerFlush()
	}
}

func (b *FlowEnricher) loop() {
	for {
		select {
		case <-b.ticker.C:
			b.triggerFlush()
		case <-b.done:
			return
		}
	}
}

func (b *FlowEnricher) triggerFlush() {
	b.mu.Lock()
	if b.flushing || len(b.buffer) == 0 {
		b.mu.Unlock()
		return
	}
	b.flushing = true
	batch := b.buffer
	b.buffer = make([]*FlowRecord, 0, b.batchSize)
	b.mu.Unlock()

	go func() {
		b.enrichAndFeed(batch)
		b.mu.Lock()
		b.flushing = false
		b.mu.Unlock()
	}()
}

// enrichAndFeed enriches all records then feeds the telemetry aggregator
// and the raw debug tap. No database write.
func (b *FlowEnricher) enrichAndFeed(batch []*FlowRecord) {
	for _, rec := range batch {
		if b.geo != nil {
			rec.SrcHostCountry = b.geo.GetCountry(rec.SrcHost)
			rec.DstHostCountry = b.geo.GetCountry(rec.DstHost)
			rec.PeerSrcASName = b.geo.GetASNName(rec.SrcHost)
			rec.PeerDstASName = b.geo.GetASNName(rec.DstHost)
		}
		if b.ifNames != nil {
			if rec.InputInterface != 0 {
				rec.InputInterfaceName = b.ifNames.Get(rec.InputInterface)
			}
			if rec.OutputInterface != 0 {
				rec.OutputInterfaceName = b.ifNames.Get(rec.OutputInterface)
			}
		}
		if b.ranger != nil {
			b.enrichBGP(rec)
		}
	}

	// ── Telemetry tap ──────────────────────────────────────────────────────
	if telemetry.Global != nil {
		for _, rec := range batch {
			telemetry.Global.Ingest(&telemetry.Record{
				SrcHost:             rec.SrcHost,
				DstHost:             rec.DstHost,
				PeerSrcAS:           rec.PeerSrcAS,
				PeerDstAS:           rec.PeerDstAS,
				PeerSrcASName:       rec.PeerSrcASName,
				PeerDstASName:       rec.PeerDstASName,
				Bytes:               rec.Bytes,
				Packets:             rec.Packets,
				FlowDirection:       rec.FlowDirection,
				Exporter:            rec.Exporter,
				DstPort:             rec.DstPort,
				InputInterface:      rec.InputInterface,
				OutputInterface:     rec.OutputInterface,
				InputInterfaceName:  rec.InputInterfaceName,
				OutputInterfaceName: rec.OutputInterfaceName,
				DurSec:              flowDurSec(rec),
			})
		}
	}

	// ── FlowStore tap ──────────────────────────────────────────────────────
	if flowstore.Global != nil {
		for _, rec := range batch {
			flowstore.Global.Accumulate(&flowstore.FlowEvent{
				FlowDirection:       rec.FlowDirection,
				Exporter:            rec.Exporter,
				SrcHost:             rec.SrcHost,
				DstHost:             rec.DstHost,
				PeerSrcAS:           rec.PeerSrcAS,
				PeerSrcASName:       rec.PeerSrcASName,
				PeerDstAS:           rec.PeerDstAS,
				PeerDstASName:       rec.PeerDstASName,
				InputInterface:      rec.InputInterface,
				OutputInterface:     rec.OutputInterface,
				InputInterfaceName:  rec.InputInterfaceName,
				OutputInterfaceName: rec.OutputInterfaceName,
				Proto:               rec.Proto,
				TCPFlags:            rec.TCPFlags,
				SrcPort:             rec.SrcPort,
				DstPort:             rec.DstPort,
				Bytes:               rec.Bytes,
				Packets:             rec.Packets,
				DurSec:              flowDurSec(rec),
			})
		}
	}

	// ── Mail egress tap ────────────────────────────────────────────────────
	// TCP from one of our addresses to a remote mail port. Port check first:
	// it rejects almost every flow before the classifier runs.
	if b.mail != nil && b.dir != nil {
		for _, rec := range batch {
			if rec.Proto != 6 || !b.mail.WantsPort(rec.DstPort) {
				continue
			}
			if !b.dir.IsMyIP(rec.SrcHost) || b.dir.IsMyIP(rec.DstHost) ||
				b.dir.Classify(rec.Exporter, rec.InputInterface, rec.OutputInterface, rec.SrcHost, rec.DstHost, rec.FlowDirection).Inbound {
				continue
			}
			dstAS := rec.PeerDstAS
			if dstAS == 0 && b.geo != nil {
				// No NetFlow/RIB origin AS: use GeoIP's, which already named it.
				dstAS = b.geo.GetASNNumber(rec.DstHost)
			}
			b.mail.Observe(mailwatch.Flow{
				Src:       rec.SrcHost,
				Dst:       rec.DstHost,
				DstPort:   rec.DstPort,
				DstAS:     dstAS,
				DstASName: rec.PeerDstASName,
				Bytes:     rec.Bytes,
				Packets:   rec.Packets,
			})
		}
	}

	// ── Flow-log tap (Phase 2 Tier 0) ──────────────────────────────────────
	// Non-blocking: Enqueue samples + drops on a full buffer, never blocks.
	if flowlog.Global != nil {
		for _, rec := range batch {
			dir := ""
			if b.dir != nil {
				if b.dir.Classify(rec.Exporter, rec.InputInterface, rec.OutputInterface, rec.SrcHost, rec.DstHost, rec.FlowDirection).Inbound {
					dir = "in"
				} else {
					dir = "out"
				}
			}
			flowlog.Global.Enqueue(flowlog.Row{
				Ts:       rec.TimestampEnd.Unix(),
				SrcIP:    rec.SrcHost,
				DstIP:    rec.DstHost,
				SrcPort:  rec.SrcPort,
				DstPort:  rec.DstPort,
				Proto:    rec.Proto,
				TCPFlags: rec.TCPFlags,
				Bytes:    rec.Bytes,
				Packets:  rec.Packets,
				InIface:  rec.InputInterface,
				OutIface: rec.OutputInterface,
				SrcAS:    rec.PeerSrcAS,
				DstAS:    rec.PeerDstAS,
				Dir:      dir,
			})
		}
	}

	// ── Raw debug tap ──────────────────────────────────────────────────────
	// (RawTap is fed in main.go from the raw NetFlow map, before conversion)
}

// flowDurSec is how long a record covered by the router's own clock
// (end − start), used to spread its bytes over time; 0 when unknown.
func flowDurSec(rec *FlowRecord) int64 {
	if rec.TimestampStart.IsZero() || rec.TimestampEnd.IsZero() {
		return 0
	}
	if d := rec.TimestampEnd.Unix() - rec.TimestampStart.Unix(); d > 0 {
		return d
	}
	return 0
}

func (b *FlowEnricher) enrichBGP(rec *FlowRecord) {
	if dst := net.ParseIP(rec.DstHost); dst != nil {
		if entry, ok := b.bestMatch(dst); ok {
			if b.storeASPath && len(rec.ASPath) == 0 {
				rec.ASPath = entry.ASPath
			}
			if rec.LocalPref == 0 {
				rec.LocalPref = entry.LocalPref
			}
			if rec.DstAS == 0 {
				rec.DstAS = entry.ASN
			}
			if rec.PeerDstAS == 0 {
				rec.PeerDstAS = entry.ASN
			}
		}
	}
	if src := net.ParseIP(rec.SrcHost); src != nil {
		if entry, ok := b.bestMatch(src); ok && rec.PeerSrcAS == 0 {
			rec.PeerSrcAS = entry.ASN
		}
	}
}

func (b *FlowEnricher) bestMatch(ip net.IP) (bgp.BGPEnrichedEntry, bool) {
	entries, err := b.ranger.ContainingNetworks(ip)
	if err != nil || len(entries) == 0 {
		return bgp.BGPEnrichedEntry{}, false
	}
	best := entries[0]
	bestLen, _ := best.Network().Mask.Size()
	for _, e := range entries[1:] {
		if l, _ := e.Network().Mask.Size(); l > bestLen {
			bestLen = l
			best = e
		}
	}
	entry, ok := best.(bgp.BGPEnrichedEntry)
	return entry, ok
}

func (b *FlowEnricher) Close() {
	b.ticker.Stop()
	close(b.done)
	b.triggerFlush()
	time.Sleep(200 * time.Millisecond)
}
