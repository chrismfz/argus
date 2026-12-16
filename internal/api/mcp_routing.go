package api

// mcp_routing.go — closures behind the MCP routing / upstream tools
// (internal/mcpserver/routing_tools.go). Same reads the pathfinder, routewatch,
// bgp and telemetry HTTP endpoints do; the only side effect anywhere here is the
// optional route_lookup probe, a 3-packet ping from the router.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"argus/internal/bgp"
	"argus/internal/bgpmon"
	"argus/internal/bgpstate"
	"argus/internal/flowstore"
	"argus/internal/mcpserver"
	"argus/internal/pathfinder"
	"argus/internal/telemetry"
)

const (
	mcpTopASNsDefault     = 30
	mcpTopASNsMax         = 200
	mcpTopASNsMaxHours    = 720 // 30 days; whole days come from the daily ASN×iface rollup
	mcpUpstreamTopDefault = 10
	mcpASNRoutesDefault   = 50
	mcpASNRoutesMax       = 500
	mcpProbeMaxPaths      = 8

	// mcpTopASNsDeadline keeps the top_asns scan inside the API server's 30s
	// WriteTimeout, so a too-wide window returns a clear tool error instead of
	// a dropped connection.
	mcpTopASNsDeadline = 25 * time.Second
)

func mcpRoutingTools(t *mcpserver.Tools) {
	t.TopASNs = mcpTopASNs
	t.UpstreamTraffic = mcpUpstreamTraffic
	t.RouteLookup = mcpRouteLookup
	t.ASNRoutes = mcpASNRoutes
	t.TransitOverview = func() (any, error) {
		if RIB == nil {
			return nil, errors.New("RIB watcher not ready")
		}
		res, _ := routeWatchStatus()
		return res, nil
	}
	t.BGPSessions = func() (any, error) { return bgpSessionsSnapshot() }
	t.BGPEvents = func(limit int, session string) (any, error) {
		if DB == nil {
			return nil, errors.New("database not available")
		}
		events, err := bgpmon.ListEvents(DB, limit, session)
		if err != nil {
			return nil, err
		}
		if events == nil {
			events = []bgpstate.SessionEvent{}
		}
		return map[string]any{"count": len(events), "session": session, "events": events}, nil
	}
}

// ── top_asns ──────────────────────────────────────────────────────────────────

type mcpUpstreamShare struct {
	Iface    string  `json:"iface"`
	BytesIn  uint64  `json:"bytes_in"`
	BytesOut uint64  `json:"bytes_out"`
	SharePct float64 `json:"share_pct"` // of this ASN's ranked bytes
}

type mcpRouteHint struct {
	Transit  string         `json:"transit"`            // dominant first-hop label over the ASN's prefixes
	Transits map[string]int `json:"transits"`           // label → prefix count
	Prefixes int            `json:"prefixes"`           // prefixes originated, in the RIB
	MinHops  int            `json:"min_hops"`           // shortest AS-path length over its prefixes
	ASPath   []uint32       `json:"sample_as_path"`     // one shortest best path
	NextHop  string         `json:"next_hop,omitempty"` // of the sample path
}

type mcpTopASN struct {
	Rank       int                `json:"rank"`
	ASN        uint32             `json:"asn"`
	Name       string             `json:"name,omitempty"`
	BytesIn    uint64             `json:"bytes_in"`
	BytesOut   uint64             `json:"bytes_out"`
	GBPerDay   float64            `json:"gb_per_day"` // ranked bytes, normalised to 24h
	SharePct   float64            `json:"share_pct"`  // of the (post-exclusion) ranked total
	Upstreams  []mcpUpstreamShare `json:"upstreams"`
	Route      *mcpRouteHint      `json:"route,omitempty"`
	RouteError string             `json:"route_error,omitempty"`
}

// mcpTopASNsWholeDaysAbove is the window (hours) above which top_asns reports
// whole UTC days: the last ceil(hours/24) complete days, ending today 00:00
// UTC. Those are served entirely from the daily ASN×iface rollup (~0.45s
// for a month, ~8k rows/day after tail folding), whereas a "now minus N hours" window always needs one full
// day's worth of 5-min timeline for its two partial edge days (~2M rows, ~7s).
// Complete days also avoid weighting the result toward one time of day.
const mcpTopASNsWholeDaysAbove = 48

// mcpTopASNsWindow returns the [since, until) window for a top_asns request.
func mcpTopASNsWindow(now time.Time, hours int) (since, until int64) {
	if hours <= mcpTopASNsWholeDaysAbove {
		until = now.Unix()
		return until - int64(hours)*3600, until
	}
	days := int64((hours + 23) / 24)
	until = now.UTC().Truncate(24 * time.Hour).Unix()
	return until - days*86400, until
}

func mcpTopASNs(q mcpserver.TopASNQuery) (any, error) {
	if DB == nil {
		return nil, errors.New("flow DB unavailable")
	}
	hours := q.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > mcpTopASNsMaxHours {
		hours = mcpTopASNsMaxHours
	}
	top := q.Top
	if top <= 0 {
		top = mcpTopASNsDefault
	}
	if top > mcpTopASNsMax {
		top = mcpTopASNsMax
	}
	since, until := mcpTopASNsWindow(time.Now(), hours)

	ctx, cancel := context.WithTimeout(context.Background(), mcpTopASNsDeadline)
	defer cancel()

	// Whole-day windows start no earlier than the oldest whole day held: an
	// older start would only add a partly pruned timeline day (incomplete, and
	// a ~2M-row scan). Until the rollup has a month of history this shortens a
	// 720h request; the reply says so.
	windowNote := ""
	if hours > mcpTopASNsWholeDaysAbove {
		if oldest, ok, err := flowstore.ASNIfaceOldestWholeDay(ctx, DB); err == nil && ok && oldest > since && oldest < until {
			windowNote = fmt.Sprintf("asked for %d days but only %d whole days are held (rollup + timeline); the window starts at the oldest one",
				(until-since)/86400, (until-oldest)/86400)
			since = oldest
		}
	}
	res, err := flowstore.QueryASNUpstreamSplit(ctx, DB, since, until, top, q.Dir, q.ExcludeUpstream)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("top_asns over %dh did not finish within %s (whole days read the daily rollup, but the partial edge days and any day not rolled yet scan ~2M timeline rows per day, slower when the disk cache is cold); ask for fewer hours", hours, mcpTopASNsDeadline)
		}
		return nil, err
	}

	rankedTotal := res.TotalIn + res.TotalOut
	switch q.Dir {
	case "in":
		rankedTotal = res.TotalIn
	case "out":
		rankedTotal = res.TotalOut
	}
	windowHours := float64(until-since) / 3600 // after whole-day snapping/clamping
	dayFactor := 24.0 / windowHours

	var hints map[uint32]*mcpRouteHint
	if q.WithPaths && RIB != nil {
		want := make(map[uint32]bool, len(res.ASNs))
		for _, a := range res.ASNs {
			want[a.ASN] = true
		}
		hints = ribRouteHints(want)
	}

	out := make([]mcpTopASN, 0, len(res.ASNs))
	for i, a := range res.ASNs {
		ranked := a.Total(q.Dir)
		row := mcpTopASN{
			Rank: i + 1, ASN: a.ASN, Name: a.Name,
			BytesIn: a.BytesIn, BytesOut: a.BytesOut,
			GBPerDay: round2(float64(ranked) * dayFactor / 1e9),
			SharePct: pct(ranked, rankedTotal),
		}
		for _, u := range a.Upstreams {
			ub := u.BytesIn + u.BytesOut
			switch q.Dir {
			case "in":
				ub = u.BytesIn
			case "out":
				ub = u.BytesOut
			}
			row.Upstreams = append(row.Upstreams, mcpUpstreamShare{
				Iface: u.Iface, BytesIn: u.BytesIn, BytesOut: u.BytesOut, SharePct: pct(ub, ranked),
			})
		}
		if q.WithPaths {
			if RIB == nil {
				row.RouteError = "RIB watcher not ready"
			} else if h := hints[a.ASN]; h != nil {
				row.Route = h
			} else {
				row.RouteError = "no prefix originated by this ASN in the RIB"
			}
		}
		out = append(out, row)
	}

	perUp := make([]map[string]any, 0, len(res.PerUpstream))
	for _, u := range res.PerUpstream {
		perUp = append(perUp, map[string]any{
			"iface": u.Iface, "bytes_in": u.BytesIn, "bytes_out": u.BytesOut,
			"gb_per_day_in":  round2(float64(u.BytesIn) * dayFactor / 1e9),
			"gb_per_day_out": round2(float64(u.BytesOut) * dayFactor / 1e9),
		})
	}

	reply := map[string]any{
		"since": res.Since, "until": res.Until, "hours": round2(windowHours), "dir": q.Dir,
		"exclude_upstream": q.ExcludeUpstream,
		"total_in":         res.TotalIn, "total_out": res.TotalOut,
		"excluded_in": res.ExcludedIn, "excluded_out": res.ExcludedOut,
		"per_upstream": perUp,
		"asn_count":    res.ASNCount,
		"asns":         out,
		"note": "bytes come from the 5-min per-interface flow timeline and its daily rollup (every ASN counted, as exported by the router). " +
			"route = how the RIB's best paths reach the ASN's prefixes today; transit labels come from pathfinder.transit_asn_map.",
	}
	if windowNote != "" {
		reply["window_note"] = windowNote
	}
	if res.Others != nil {
		reply["others"] = map[string]any{
			"bytes_in": res.Others.BytesIn, "bytes_out": res.Others.BytesOut,
			"share_pct": pct(res.Others.Total(q.Dir), rankedTotal),
			"note":      "tail ASNs below flowstore.daily_asn_iface_min_share of a day's bytes, folded in the daily rollup; counted in all totals, never ranked",
		}
		reply["asn_count_is_min"] = true
	}
	return reply, nil
}

// ribRouteHints makes one pass over the RIB snapshot and, for each wanted
// origin ASN, tallies the first-hop transit label per prefix and keeps the
// shortest best path.
func ribRouteHints(want map[uint32]bool) map[uint32]*mcpRouteHint {
	out := make(map[uint32]*mcpRouteHint, len(want))
	for _, entry := range RIB.Snapshot() {
		p := entry.ActivePath
		if p == nil || len(p.ASPath) == 0 {
			continue
		}
		origin := p.ASPath[len(p.ASPath)-1]
		if !want[origin] {
			continue
		}
		h := out[origin]
		if h == nil {
			h = &mcpRouteHint{Transits: map[string]int{}}
			out[origin] = h
		}
		h.Prefixes++
		if label := rwTransitLabel(p.ASPath); label != "" {
			h.Transits[label]++
		}
		if h.MinHops == 0 || len(p.ASPath) < h.MinHops {
			h.MinHops = len(p.ASPath)
			h.ASPath = p.ASPath
			h.NextHop = p.NextHop
		}
	}
	for _, h := range out {
		best := 0
		for label, n := range h.Transits {
			if n > best || (n == best && label < h.Transit) {
				best, h.Transit = n, label
			}
		}
	}
	return out
}

// ── upstream_traffic ──────────────────────────────────────────────────────────

func mcpUpstreamTraffic(minutes, top int) (any, error) {
	if telemetry.Global == nil {
		return nil, errors.New("telemetry not yet initialised")
	}
	if minutes <= 0 {
		minutes = 60
	}
	if minutes > MaxWindowMinutes {
		minutes = MaxWindowMinutes
	}
	if top <= 0 {
		top = mcpUpstreamTopDefault
	}

	series := telemetry.QueryInterfacesAny(TelemetryDB, minutes)
	var grandIn, grandOut uint64
	for _, s := range series {
		grandIn += s.TotalIn
		grandOut += s.TotalOut
	}

	// ASN split per interface — accumulated since the last daily reset.
	pairsIn, pairsOut := telemetry.Global.QueryIfaceASNSankey(100000)
	byIface := map[string]map[string][]telemetry.IfaceSankeyPair{}
	add := func(pairs []telemetry.IfaceSankeyPair, dir string) {
		for _, p := range pairs { // already sorted by bytes desc
			m := byIface[p.IfaceName]
			if m == nil {
				m = map[string][]telemetry.IfaceSankeyPair{}
				byIface[p.IfaceName] = m
			}
			if len(m[dir]) < top {
				m[dir] = append(m[dir], p)
			}
		}
	}
	add(pairsIn, "in")
	add(pairsOut, "out")

	secs := float64(minutes * 60)
	ups := make([]map[string]any, 0, len(series))
	for _, s := range series {
		var peakIn, peakOut uint64
		var peakInTs, peakOutTs int64
		for _, b := range s.Series {
			if b.BytesIn > peakIn {
				peakIn, peakInTs = b.BytesIn, b.Ts
			}
			if b.BytesOut > peakOut {
				peakOut, peakOutTs = b.BytesOut, b.Ts
			}
		}
		u := map[string]any{
			"iface": s.Name, "index": s.Index,
			"bytes_in": s.TotalIn, "bytes_out": s.TotalOut,
			"avg_bps_in":         int64(float64(s.TotalIn) * 8 / secs),
			"avg_bps_out":        int64(float64(s.TotalOut) * 8 / secs),
			"peak_minute_bps_in": int64(peakIn * 8 / 60), "peak_minute_in_ts": peakInTs,
			"peak_minute_bps_out": int64(peakOut * 8 / 60), "peak_minute_out_ts": peakOutTs,
			"share_in_pct":  pct(s.TotalIn, grandIn),
			"share_out_pct": pct(s.TotalOut, grandOut),
		}
		if m := byIface[s.Name]; m != nil {
			u["top_asns_in"] = m["in"]
			u["top_asns_out"] = m["out"]
		}
		ups = append(ups, u)
	}

	return map[string]any{
		"minutes":         minutes,
		"upstreams":       ups,
		"asn_split_since": telemetry.Global.AccumulatorsSince().Unix(),
		"note":            "rates are from NetFlow byte counts on upstream interfaces; top_asns_* cover the time since asn_split_since (the daily reset, or the last argus restart), not the requested window.",
	}, nil
}

// ── route_lookup ──────────────────────────────────────────────────────────────

func mcpRouteLookup(target string, probe bool) (any, error) {
	var ip net.IP
	var prefix string
	if strings.Contains(target, "/") {
		_, n, err := net.ParseCIDR(target)
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q", target)
		}
		prefix = n.String()
	} else {
		ip = net.ParseIP(target)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP %q", target)
		}
		p, ok := ribCoveringPrefix(ip)
		if !ok {
			return nil, fmt.Errorf("no route covering %s in the RIB", ip)
		}
		prefix = p
	}

	out := map[string]any{"target": target, "prefix": prefix}

	if PathfinderResolver != nil {
		if res, err := PathfinderResolver.ResolvePrefix(prefix); err == nil && res != nil {
			out["best_path"] = res.BestPath
			if len(res.AltPaths) > 0 {
				out["alt_paths"] = res.AltPaths
			}
		} else if err != nil {
			out["best_path_error"] = err.Error()
		}
	} else {
		out["best_path_error"] = "pathfinder not ready — BGP not connected"
	}

	if PathfinderROSClient == nil {
		out["router_paths_error"] = "RouterOS not connected — only argus's best path is known"
		return out, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	routes, err := PathfinderROSClient.ListDetailedRoutesByPrefix(ctx, prefix)
	cancel()
	if err != nil {
		out["router_paths_error"] = err.Error()
		return out, nil
	}
	addrCtx, addrCancel := context.WithTimeout(context.Background(), 3*time.Second)
	addrs, _ := PathfinderROSClient.ListIPAddresses(addrCtx)
	addrCancel()
	paths := rosRoutesToSummary(routes, addrs)

	for _, p := range paths {
		if p.Active {
			out["active_upstream"] = p.Upstream
			break
		}
	}

	if probe {
		if ip == nil {
			out["probe_error"] = "probe needs an IP target, not a prefix"
		} else {
			probePaths(ip.String(), paths)
			if f := fastestPath(paths); f != nil {
				out["fastest"] = map[string]any{
					"upstream": f.Upstream, "interface": f.Interface, "rtt_ms": f.RTTms, "active": f.Active,
				}
			}
			out["probe_note"] = "RTT is a 3-packet ping from the router with each path's local peering address as source; it measures that upstream only if the router policy-routes by source address (as the pathfinder traceroute assumes)."
		}
	}
	out["router_paths"] = paths
	out["path_count"] = len(paths)
	return out, nil
}

// probePaths pings ip once per distinct local source address, in parallel,
// and writes RTT/loss onto every path that uses that source.
func probePaths(ip string, paths []pathfinder.RouteSummary) {
	type res struct {
		rtt, loss float64
		err       string
	}
	srcs := []string{}
	seen := map[string]bool{}
	for _, p := range paths {
		if p.LocalIP != "" && !seen[p.LocalIP] && len(srcs) < mcpProbeMaxPaths {
			seen[p.LocalIP] = true
			srcs = append(srcs, p.LocalIP)
		}
	}
	results := make(map[string]res, len(srcs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, src := range srcs {
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r := PathfinderROSClient.PingHost(ctx, ip, 3, src)
			mu.Lock()
			results[src] = res{rtt: r.AvgRTTms, loss: r.LossPct, err: r.Error}
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	for i := range paths {
		r, ok := results[paths[i].LocalIP]
		if !ok {
			if paths[i].LocalIP == "" {
				paths[i].RTTError = "no local source address for this path"
			}
			continue
		}
		paths[i].RTTms, paths[i].RTTLoss, paths[i].RTTError = r.rtt, r.loss, r.err
	}
}

// fastestPath returns the path with the lowest RTT that got any reply.
func fastestPath(paths []pathfinder.RouteSummary) *pathfinder.RouteSummary {
	var best *pathfinder.RouteSummary
	for i := range paths {
		p := &paths[i]
		if p.RTTms <= 0 || p.RTTLoss >= 100 || p.RTTError != "" {
			continue
		}
		if best == nil || p.RTTms < best.RTTms {
			best = p
		}
	}
	return best
}

// ribCoveringPrefix returns the longest RIB prefix containing ip.
func ribCoveringPrefix(ip net.IP) (string, bool) {
	if Ranger == nil {
		return "", false
	}
	entries, err := Ranger.ContainingNetworks(ip)
	if err != nil || len(entries) == 0 {
		return "", false
	}
	longest := entries[0]
	for _, e := range entries {
		if lenMask(e.Network().Mask) > lenMask(longest.Network().Mask) {
			longest = e
		}
	}
	if _, ok := longest.(bgp.BGPEnrichedEntry); !ok {
		return "", false
	}
	n := longest.Network()
	return n.String(), true
}

// ── asn_routes ────────────────────────────────────────────────────────────────

func mcpASNRoutes(asn uint32, limit int) (any, error) {
	if PathfinderResolver == nil {
		return nil, errors.New("pathfinder not ready — BGP not connected")
	}
	if limit <= 0 {
		limit = mcpASNRoutesDefault
	}
	if limit > mcpASNRoutesMax {
		limit = mcpASNRoutesMax
	}
	res, err := PathfinderResolver.ResolveASN(asn, "")
	if err != nil {
		return nil, err
	}
	upstreams := map[string]int{}
	hops := map[int]int{}
	for _, p := range res.Prefixes {
		if p.BestPath == nil {
			continue
		}
		// BestPath.Upstream is the interface towards argus's own BGP peer
		// (e.g. bridgeMain), the same for every prefix; label by the first
		// AS-path hop instead, as top_asns and transit_overview do.
		label := rwTransitLabel(p.BestPath.ASPath)
		if label == "" {
			label = "unknown"
		}
		upstreams[label]++
		hops[len(p.BestPath.ASPath)]++
	}
	sort.Slice(res.Prefixes, func(i, j int) bool { return res.Prefixes[i].Prefix < res.Prefixes[j].Prefix })
	total := len(res.Prefixes)
	if total > limit {
		res.Prefixes = res.Prefixes[:limit]
	}
	return map[string]any{
		"asn":             asn,
		"prefix_count":    total,
		"returned":        len(res.Prefixes),
		"by_transit":      upstreams,
		"by_as_path_hops": hops,
		"prefixes":        res.Prefixes,
		"note":            "IPv4 unicast RIB of argus's BGP speaker (best path per prefix as the router exports it). Use route_lookup for the router's alternative paths.",
	}, nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return round2(float64(part) * 100 / float64(whole))
}

func round2(f float64) float64 {
	return float64(int64(f*100+0.5)) / 100
}
