package api

// overview.go — the /overview network front page and its two JSON endpoints:
//
//   GET /api/overview?range=1h|24h|7d|30d
//       fast: per-uplink traffic series, KPIs, BGP/blackhole counts, top
//       hosts and a merged event feed. Reads the telemetry ring (≤24h), the
//       per-minute interface buckets (7d) or the daily ASN×iface rollup (30d).
//   GET /api/overview/networks?range=…&dir=both|in|out
//       slow on a cold 24h window (~2M timeline rows), so cached per
//       (range, dir) for overview.networks_cache_seconds: top networks with
//       their uplink split and best path, plus routing insights.

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"argus/internal/alerter"
	"argus/internal/bgpstate"
	"argus/internal/config"
	"argus/internal/flowstore"
	"argus/internal/mcpserver"
	"argus/internal/telemetry"
)

type ovRange struct {
	Key     string
	Minutes int
	Step    int64 // seconds per chart point
}

var ovRanges = []ovRange{
	{"1h", 60, 60},
	{"24h", 1440, 600},
	{"7d", 10080, 3600},
	{"30d", 43200, 86400},
}

func parseOvRange(s string) ovRange {
	for _, r := range ovRanges {
		if r.Key == s {
			return r
		}
	}
	return ovRanges[1]
}

// ── uplink selection ─────────────────────────────────────────────────────────

type ovUplinkSel struct {
	byName  map[string]config.OverviewUplink
	byIndex map[uint32]bool
}

func newOvUplinkSel(cfg *config.Config) ovUplinkSel {
	sel := ovUplinkSel{byName: map[string]config.OverviewUplink{}, byIndex: map[uint32]bool{}}
	if cfg == nil {
		return sel
	}
	for _, u := range cfg.Overview.Uplinks {
		if u.Iface != "" {
			sel.byName[u.Iface] = u
		}
	}
	for _, i := range cfg.UpstreamInterfaces {
		sel.byIndex[i] = true
	}
	for _, l := range cfg.UpstreamInterfacesByExporter {
		for _, i := range l {
			sel.byIndex[i] = true
		}
	}
	return sel
}

// pick reports whether an interface is an uplink, and its settings.
// Configured names win; else upstream ifindexes; else every interface.
func (s ovUplinkSel) pick(index uint32, name string) (config.OverviewUplink, bool) {
	if len(s.byName) > 0 {
		u, ok := s.byName[name]
		return u, ok
	}
	if len(s.byIndex) > 0 && index != 0 && !s.byIndex[index] {
		return config.OverviewUplink{}, false
	}
	return config.OverviewUplink{Iface: name}, true
}

func (s ovUplinkSel) kinds() map[string]string {
	k := map[string]string{}
	for n, u := range s.byName {
		if u.Kind != "" {
			k[n] = strings.ToLower(u.Kind)
		}
	}
	return k
}

// ── series ───────────────────────────────────────────────────────────────────

type ovSeriesLine struct {
	Iface string  `json:"iface"`
	Label string  `json:"label"`
	Kind  string  `json:"kind,omitempty"`
	In    []int64 `json:"in"`  // bps per point
	Out   []int64 `json:"out"` // bps per point
}

type ovUplink struct {
	Iface        string  `json:"iface"`
	Label        string  `json:"label"`
	Kind         string  `json:"kind,omitempty"`
	CapacityMbps float64 `json:"capacity_mbps,omitempty"`
	BytesIn      uint64  `json:"bytes_in"`
	BytesOut     uint64  `json:"bytes_out"`
	NowBpsIn     int64   `json:"now_bps_in"`
	NowBpsOut    int64   `json:"now_bps_out"`
	PeakBpsIn    int64   `json:"peak_bps_in"`
	PeakBpsOut   int64   `json:"peak_bps_out"`
	ShareInPct   float64 `json:"share_in_pct"`
	ShareOutPct  float64 `json:"share_out_pct"`
	UtilPct      float64 `json:"util_pct,omitempty"` // max(now in, now out) / capacity
}

// ovBucket sums sparse per-minute (or per-day) samples into fixed points of
// step seconds over [start, start+n*step). Out-of-range samples are dropped.
func ovBucket(start, step int64, n int, ts []int64, bytes []uint64) []int64 {
	out := make([]int64, n)
	sums := make([]uint64, n)
	for i, t := range ts {
		if t < start {
			continue
		}
		k := int((t - start) / step)
		if k >= n {
			continue
		}
		sums[k] += bytes[i]
	}
	for i, b := range sums {
		out[i] = int64(b * 8 / uint64(step))
	}
	return out
}

type ovTraffic struct {
	Start    int64
	Step     int64
	Points   int
	Lines    []ovSeriesLine
	Uplinks  []ovUplink
	TotalIn  uint64
	TotalOut uint64
	Note     string
}

func ovBuildTraffic(rg ovRange, sel ovUplinkSel, now time.Time) (*ovTraffic, error) {
	t := &ovTraffic{Step: rg.Step}
	type acc struct {
		u        config.OverviewUplink
		ts       []int64
		in, out  []uint64
		totIn    uint64
		totOut   uint64
		position int
	}
	var accs []*acc
	byName := map[string]*acc{}
	get := func(u config.OverviewUplink) *acc {
		if a := byName[u.Iface]; a != nil {
			return a
		}
		a := &acc{u: u, position: len(accs)}
		accs = append(accs, a)
		byName[u.Iface] = a
		return a
	}

	if rg.Minutes <= 10080 {
		endMin := (now.Unix() / 60) * 60
		t.Points = int(int64(rg.Minutes) * 60 / rg.Step)
		t.Start = (endMin/rg.Step)*rg.Step - int64(t.Points-1)*rg.Step
		for _, s := range telemetry.QueryInterfacesAny(TelemetryDB, rg.Minutes) {
			u, ok := sel.pick(s.Index, s.Name)
			if !ok {
				continue
			}
			a := get(u)
			for _, b := range s.Series {
				a.ts = append(a.ts, b.Ts)
				a.in = append(a.in, b.BytesIn)
				a.out = append(a.out, b.BytesOut)
			}
			a.totIn += s.TotalIn
			a.totOut += s.TotalOut
		}
	} else {
		if DB == nil {
			return nil, fmt.Errorf("flow DB unavailable")
		}
		today := now.UTC().Truncate(24 * time.Hour).Unix()
		days := int64(rg.Minutes / 1440)
		t.Start, t.Points = today-days*86400, int(days)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		rows, err := flowstore.QueryIfaceDailyBytes(ctx, DB, t.Start, today)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			u, ok := sel.pick(0, r.Iface)
			if !ok {
				continue
			}
			a := get(u)
			a.ts = append(a.ts, r.Day)
			a.in = append(a.in, r.BytesIn)
			a.out = append(a.out, r.BytesOut)
			a.totIn += r.BytesIn
			a.totOut += r.BytesOut
		}
		t.Note = "whole UTC days from the daily rollup; today is not included"
	}

	// Configured uplinks keep their configured order; others go by volume.
	order := map[string]int{}
	if cfg := config.AppConfig; cfg != nil {
		for i, u := range cfg.Overview.Uplinks {
			order[u.Iface] = i
		}
	}
	sort.SliceStable(accs, func(i, j int) bool {
		oi, iok := order[accs[i].u.Iface]
		oj, jok := order[accs[j].u.Iface]
		if iok && jok {
			return oi < oj
		}
		if iok != jok {
			return iok
		}
		return accs[i].totIn+accs[i].totOut > accs[j].totIn+accs[j].totOut
	})

	for _, a := range accs {
		t.TotalIn += a.totIn
		t.TotalOut += a.totOut
	}
	nowIn, nowOut := ovNowRates(sel)
	for _, a := range accs {
		label := a.u.Label
		if label == "" {
			label = a.u.Iface
		}
		kind := strings.ToLower(a.u.Kind)
		line := ovSeriesLine{
			Iface: a.u.Iface, Label: label, Kind: kind,
			In:  ovBucket(t.Start, t.Step, t.Points, a.ts, a.in),
			Out: ovBucket(t.Start, t.Step, t.Points, a.ts, a.out),
		}
		t.Lines = append(t.Lines, line)
		// Peaks are taken at chart resolution, not per minute: NetFlow
		// books a long flow's bytes in the minute it is exported, so single
		// minutes can show more than line rate.
		up := ovUplink{
			Iface: a.u.Iface, Label: label, Kind: kind, CapacityMbps: a.u.CapacityMbps,
			BytesIn: a.totIn, BytesOut: a.totOut,
			NowBpsIn: nowIn[a.u.Iface], NowBpsOut: nowOut[a.u.Iface],
			PeakBpsIn: maxInt64(line.In), PeakBpsOut: maxInt64(line.Out),
			ShareInPct: pct(a.totIn, t.TotalIn), ShareOutPct: pct(a.totOut, t.TotalOut),
		}
		if a.u.CapacityMbps > 0 {
			m := up.NowBpsIn
			if up.NowBpsOut > m {
				m = up.NowBpsOut
			}
			up.UtilPct = round2(float64(m) / (a.u.CapacityMbps * 1e6) * 100)
		}
		t.Uplinks = append(t.Uplinks, up)
	}
	return t, nil
}

func maxInt64(v []int64) int64 {
	var m int64
	for _, x := range v {
		if x > m {
			m = x
		}
	}
	return m
}

// ovNowWindow is how many complete minutes "now" averages over.
const ovNowWindow = 5

// ovNowRates averages each uplink over the last ovNowWindow complete minutes.
func ovNowRates(sel ovUplinkSel) (in, out map[string]int64) {
	in, out = map[string]int64{}, map[string]int64{}
	if telemetry.Global == nil {
		return
	}
	cur := (time.Now().Unix() / 60) * 60
	for _, s := range telemetry.Global.QueryInterfaces(ovNowWindow + 1) {
		u, ok := sel.pick(s.Index, s.Name)
		if !ok {
			continue
		}
		var bi, bo uint64
		for _, b := range s.Series {
			if b.Ts >= cur {
				continue // the minute still filling
			}
			bi += b.BytesIn
			bo += b.BytesOut
		}
		in[u.Iface] += int64(bi * 8 / (ovNowWindow * 60))
		out[u.Iface] += int64(bo * 8 / (ovNowWindow * 60))
	}
	return
}

// ── events ───────────────────────────────────────────────────────────────────

type ovEvent struct {
	Ts       int64  `json:"ts"`
	Kind     string `json:"kind"`     // alert | blackhole
	Severity string `json:"severity"` // info | warning | critical | blackhole
	Source   string `json:"source,omitempty"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Link     string `json:"link,omitempty"`
}

// ovCollapseAlerts folds bursts (more than three alerts from one source in
// the same minute, as after a restart) into one line.
func ovCollapseAlerts(rows []alerter.AlertEventRow) []ovEvent {
	type key struct {
		src string
		min int64
	}
	count := map[key]int{}
	for _, r := range rows {
		count[key{r.Source, r.FiredAt.Unix() / 60}]++
	}
	seen := map[key]bool{}
	var out []ovEvent
	for _, r := range rows {
		k := key{r.Source, r.FiredAt.Unix() / 60}
		if n := count[k]; n > 3 {
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, ovEvent{
				Ts: r.FiredAt.Unix(), Kind: "alert", Severity: r.Severity, Source: r.Source,
				Title:  fmt.Sprintf("%d %s alerts", n, r.Source),
				Detail: "e.g. " + r.Title, Link: "/alerts",
			})
			continue
		}
		out = append(out, ovEvent{
			Ts: r.FiredAt.Unix(), Kind: "alert", Severity: r.Severity, Source: r.Source,
			Title: r.Title, Link: "/alerts",
		})
	}
	return out
}

func ovEvents(ctx context.Context, limit int) []ovEvent {
	if DB == nil {
		return nil
	}
	var evs []ovEvent
	if rows, err := alerter.QueryEvents(DB, alerter.QueryEventsRequest{Limit: 40}); err == nil {
		evs = append(evs, ovCollapseAlerts(rows)...)
	}
	rows, err := DB.QueryContext(ctx, `
		SELECT ts, ip, COALESCE(rule,''), COALESCE(asn_name,'')
		FROM blackhole_events WHERE event = 'announced'
		ORDER BY id DESC LIMIT 10`)
	if err == nil {
		for rows.Next() {
			var ts, ip, rule, asnName string
			if rows.Scan(&ts, &ip, &rule, &asnName) != nil {
				continue
			}
			t, err := time.Parse(time.RFC3339, ts)
			if err != nil {
				continue
			}
			detail := rule
			if asnName != "" {
				detail += " · " + asnName
			}
			evs = append(evs, ovEvent{Ts: t.Unix(), Kind: "blackhole", Severity: "blackhole",
				Title: "Blackhole " + ip, Detail: detail, Link: "/ip/" + ip})
		}
		rows.Close()
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Ts > evs[j].Ts })
	if len(evs) > limit {
		evs = evs[:limit]
	}
	return evs
}

func ovBlackholeCounts(ctx context.Context) map[string]any {
	res := map[string]any{}
	if DB == nil {
		return res
	}
	var active int
	if DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM blackholes`).Scan(&active) == nil {
		res["active"] = active
	}
	// ts is RFC3339 in the writer's local zone; a string compare is exact
	// as long as the zone is the same, which it is for one process.
	since := time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	rows, err := DB.QueryContext(ctx, `SELECT event, COUNT(*) FROM blackhole_events WHERE ts >= ? GROUP BY event`, since)
	if err == nil {
		day := map[string]int{}
		for rows.Next() {
			var ev string
			var n int
			if rows.Scan(&ev, &n) == nil {
				day[ev] = n
			}
		}
		rows.Close()
		res["last_24h"] = day
	}
	return res
}

// ── GET /api/overview ────────────────────────────────────────────────────────

func handleOverview(w http.ResponseWriter, r *http.Request) {
	rg := parseOvRange(r.URL.Query().Get("range"))
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	sel := newOvUplinkSel(config.AppConfig)
	tr, err := ovBuildTraffic(rg, sel, time.Now())
	if err != nil {
		jsonErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}

	var nowIn, nowOut int64
	var peerOut, peerIn uint64
	for _, u := range tr.Uplinks {
		nowIn += u.NowBpsIn
		nowOut += u.NowBpsOut
		if u.Kind == "ix" {
			peerOut += u.BytesOut
			peerIn += u.BytesIn
		}
	}
	var flowsPerSec float64
	if telemetry.Global != nil {
		cur := (time.Now().Unix() / 60) * 60
		var flows uint64
		for _, b := range telemetry.Global.QueryTimeSeries(ovNowWindow + 1) {
			if b.Ts < cur {
				flows += b.FlowsIn + b.FlowsOut
			}
		}
		flowsPerSec = round2(float64(flows) / (ovNowWindow * 60))
	}

	// Combined totals per point, for the KPI sparklines and the range peak.
	sumIn := make([]int64, tr.Points)
	sumOut := make([]int64, tr.Points)
	for _, l := range tr.Lines {
		for i := range l.In {
			sumIn[i] += l.In[i]
			sumOut[i] += l.Out[i]
		}
	}
	var combinedPeakIn, combinedPeakOut int64
	for i := range sumIn {
		if sumIn[i] > combinedPeakIn {
			combinedPeakIn = sumIn[i]
		}
		if sumOut[i] > combinedPeakOut {
			combinedPeakOut = sumOut[i]
		}
	}

	ts := make([]int64, tr.Points)
	for i := range ts {
		ts[i] = tr.Start + int64(i)*tr.Step
	}

	reply := map[string]any{
		"range":        rg.Key,
		"step":         tr.Step,
		"generated_at": time.Now().Unix(),
		"now": map[string]any{
			"bps_in": nowIn, "bps_out": nowOut, "flows_per_sec": flowsPerSec,
			"window_minutes": ovNowWindow,
		},
		"totals": map[string]any{
			"bytes_in": tr.TotalIn, "bytes_out": tr.TotalOut,
			"peak_bps_in": combinedPeakIn, "peak_bps_out": combinedPeakOut,
			"peak_res_sec": tr.Step,
		},
		"uplinks": tr.Uplinks,
		"series":  map[string]any{"ts": ts, "lines": tr.Lines, "sum_in": sumIn, "sum_out": sumOut},
	}
	if tr.Note != "" {
		reply["series_note"] = tr.Note
	}
	if len(sel.kinds()) > 0 {
		reply["peering_share"] = map[string]any{
			"out_pct": pct(peerOut, tr.TotalOut), "in_pct": pct(peerIn, tr.TotalIn),
		}
	}
	if snap, err := bgpSessionsSnapshot(); err == nil {
		b := map[string]any{"summary": snap["summary"], "reachable": snap["reachable"]}
		// The fullest feed, for the tile's subline (cheap: no RIB copy).
		if ss, ok := snap["sessions"].([]bgpstate.SessionStatus); ok {
			var top bgpstate.SessionStatus
			for _, s := range ss {
				if s.Established && s.PrefixesRx > top.PrefixesRx {
					top = s
				}
			}
			if top.Name != "" {
				b["fullest_feed"] = map[string]any{"session": top.Name, "remote_as": top.RemoteAS, "prefixes": top.PrefixesRx}
			}
		}
		reply["bgp"] = b
	}
	reply["blackholes"] = ovBlackholeCounts(ctx)
	if telemetry.Global != nil {
		hin, hout := telemetry.Global.QueryTopHosts(8)
		reply["hosts"] = map[string]any{
			"since": telemetry.Global.AccumulatorsSince().Unix(), "in": hin, "out": hout,
		}
	}
	reply["events"] = ovEvents(ctx, 14)
	jsonOK(w, reply)
}

// ── GET /api/overview/networks ───────────────────────────────────────────────

type ovCacheEntry struct {
	at   time.Time
	val  map[string]any
	err  error
	done chan struct{}
}

var ovNetCache = struct {
	sync.Mutex
	m map[string]*ovCacheEntry
}{m: map[string]*ovCacheEntry{}}

// ovCached returns the cached value for key, computing it at most once at a
// time (concurrent callers wait for the same computation).
func ovCached(key string, ttl time.Duration, compute func() (map[string]any, error)) (map[string]any, time.Time, error) {
	ovNetCache.Lock()
	e := ovNetCache.m[key]
	if e != nil {
		select {
		case <-e.done:
			if ttl > 0 && e.err == nil && time.Since(e.at) < ttl {
				ovNetCache.Unlock()
				return e.val, e.at, nil
			}
		default: // in flight
			ovNetCache.Unlock()
			<-e.done
			return e.val, e.at, e.err
		}
	}
	e = &ovCacheEntry{done: make(chan struct{})}
	ovNetCache.m[key] = e
	ovNetCache.Unlock()

	e.val, e.err = compute()
	e.at = time.Now()
	close(e.done)
	return e.val, e.at, e.err
}

const ovNetworksTop = 15

func handleOverviewNetworks(w http.ResponseWriter, r *http.Request) {
	rg := parseOvRange(r.URL.Query().Get("range"))
	dir := r.URL.Query().Get("dir")
	if dir != "in" && dir != "out" {
		dir = "both"
	}
	ttl := 300 * time.Second
	if cfg := config.AppConfig; cfg != nil {
		ttl = time.Duration(cfg.Overview.NetworksCacheSeconds) * time.Second
	}
	val, at, err := ovCached(rg.Key+"|"+dir, ttl, func() (map[string]any, error) {
		return ovNetworks(rg, dir)
	})
	if err != nil {
		jsonErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	out := make(map[string]any, len(val)+1)
	for k, v := range val {
		out[k] = v
	}
	out["computed_at"] = at.Unix()
	jsonOK(w, out)
}

func ovNetworks(rg ovRange, dir string) (map[string]any, error) {
	res, err := mcpTopASNs(mcpserver.TopASNQuery{
		Hours: rg.Minutes / 60, Top: ovNetworksTop, Dir: dir, WithPaths: true,
	})
	if err != nil {
		return nil, err
	}
	reply, ok := res.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected top_asns reply")
	}
	asns, _ := reply["asns"].([]mcpTopASN)

	cfg := config.AppConfig
	th := ovInsightThresholds{MinGBPerDay: 10, TransitSharePct: 90}
	if cfg != nil {
		th = ovInsightThresholds{MinGBPerDay: cfg.Overview.InsightMinGBPerDay, TransitSharePct: cfg.Overview.InsightTransitSharePct}
	}
	sel := newOvUplinkSel(cfg)
	var sessions []bgpstate.SessionStatus
	if BGPMon != nil {
		sessions = BGPMon.Sessions()
	}
	nameOf := func(asn uint32) string {
		if Geo != nil {
			return Geo.ASNName(asn)
		}
		return ""
	}
	reply["insights"] = ovInsights(asns, sel.kinds(), sessions, th, nameOf)
	reply["range"] = rg.Key
	if len(sel.kinds()) == 0 {
		reply["insights_note"] = "set overview.uplinks (kind: transit | ix) to enable transit-based insights"
	}
	return reply, nil
}

// ── insights ─────────────────────────────────────────────────────────────────

type ovInsightThresholds struct {
	MinGBPerDay     float64
	TransitSharePct float64
}

type ovInsight struct {
	Kind     string  `json:"kind"` // peering | check | path
	Title    string  `json:"title"`
	Body     string  `json:"body"`
	GBPerDay float64 `json:"gb_per_day"`
	ASN      uint32  `json:"asn,omitempty"`
	Link     string  `json:"link,omitempty"`
}

const ovMaxInsights = 4

// ovInsights derives routing hints from the top networks: who rides transit
// with no direct path (peering candidates), who rides transit although a
// direct path or session exists (worth checking), and which far-side AS
// behind our transit carries the most of it (a second-upstream argument).
func ovInsights(asns []mcpTopASN, kinds map[string]string, sessions []bgpstate.SessionStatus,
	th ovInsightThresholds, nameOf func(uint32) string) []ovInsight {

	sessionUp := map[uint32]string{}
	for _, s := range sessions {
		if s.Established && s.RemoteAS != 0 {
			if _, ok := sessionUp[s.RemoteAS]; !ok {
				sessionUp[s.RemoteAS] = s.Name
			}
		}
	}
	name := func(a mcpTopASN) string {
		if a.Name != "" {
			return shortASName(a.Name)
		}
		return fmt.Sprintf("AS%d", a.ASN)
	}

	var out []ovInsight
	type hopAgg struct {
		gb    float64
		names []string
		via   uint32
	}
	hops := map[uint32]*hopAgg{}

	for _, a := range asns {
		if a.GBPerDay < th.MinGBPerDay || len(kinds) == 0 {
			continue
		}
		var transit, total uint64
		for _, u := range a.Upstreams {
			b := u.BytesIn + u.BytesOut
			total += b
			if kinds[u.Iface] == "transit" {
				transit += b
			}
		}
		if total == 0 {
			continue
		}
		tPct := float64(transit) / float64(total) * 100
		if tPct < th.TransitSharePct {
			continue
		}
		link := fmt.Sprintf("/asn/%d", a.ASN)
		sess, hasSession := sessionUp[a.ASN]
		rt := a.Route
		switch {
		case hasSession:
			out = append(out, ovInsight{Kind: "check", ASN: a.ASN, GBPerDay: a.GBPerDay, Link: link,
				Title: fmt.Sprintf("%s: direct session up, %.0f%% still via transit", name(a), tPct),
				Body: fmt.Sprintf("Session %s is established, yet %.1f GB/day leaves over transit. Check what it announces and the local-pref / import filter.",
					sess, a.GBPerDay)})
		case rt != nil && rt.MinHops == 2:
			direct := rt.Transits["GR-IX"]
			out = append(out, ovInsight{Kind: "check", ASN: a.ASN, GBPerDay: a.GBPerDay, Link: link,
				Title: fmt.Sprintf("%s: direct path exists, %.0f%% still via transit", name(a), tPct),
				Body: fmt.Sprintf("%d of %d prefixes have a direct path in the RIB, yet %.1f GB/day leaves over transit. Check which prefixes the traffic hits and their best path.",
					direct, rt.Prefixes, a.GBPerDay)})
		default:
			body := fmt.Sprintf("%.1f GB/day over transit; its routes are not resolved yet (RIB still loading).", a.GBPerDay)
			if rt != nil {
				body = fmt.Sprintf("None of its %d prefixes has a direct path (shortest is %d AS hops). A direct or IX session would take %.1f GB/day off transit.",
					rt.Prefixes, rt.MinHops, a.GBPerDay)
			}
			out = append(out, ovInsight{Kind: "peering", ASN: a.ASN, GBPerDay: a.GBPerDay, Link: link,
				Title: fmt.Sprintf("%s: %.0f GB/day, %.0f%% via transit", name(a), a.GBPerDay, tPct),
				Body:  body})
		}
		if rt != nil && len(rt.ASPath) >= 4 {
			far := rt.ASPath[2]
			h := hops[far]
			if h == nil {
				h = &hopAgg{via: rt.ASPath[1]}
				hops[far] = h
			}
			h.gb += a.GBPerDay
			h.names = append(h.names, name(a))
		}
	}

	// The biggest far-side AS, if it carries more than one network.
	var bestFar uint32
	var best *hopAgg
	for asn, h := range hops {
		if len(h.names) < 2 {
			continue
		}
		if best == nil || h.gb > best.gb || (h.gb == best.gb && asn < bestFar) {
			best, bestFar = h, asn
		}
	}
	if best != nil {
		farName := fmt.Sprintf("AS%d", bestFar)
		if n := nameOf(bestFar); n != "" {
			farName = fmt.Sprintf("AS%d %s", bestFar, shortASName(n))
		}
		out = append(out, ovInsight{Kind: "path", ASN: bestFar, GBPerDay: round2(best.gb),
			Link:  fmt.Sprintf("/asn/%d", bestFar),
			Title: fmt.Sprintf("%.0f GB/day rides AS%d → %s", best.gb, best.via, farName),
			Body: fmt.Sprintf("%s reach us through %s behind our transit. A second upstream that peers with them directly would shorten these paths.",
				strings.Join(best.names, ", "), farName)})
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].GBPerDay > out[j].GBPerDay })
	if len(out) > ovMaxInsights {
		out = out[:ovMaxInsights]
	}
	return out
}

// shortASName trims registry boilerplate: "Facebook, Inc." → "Facebook".
func shortASName(s string) string {
	for _, cut := range []string{",", " Inc", " LLC", " GmbH", " S.A.", " SA", " Ltd", " B.V."} {
		if i := strings.Index(s, cut); i > 0 {
			s = s[:i]
		}
	}
	return strings.TrimSpace(s)
}

// ── page ─────────────────────────────────────────────────────────────────────

func handleOverviewPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(overviewHTML)
}
