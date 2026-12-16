package mcpserver

// routing_tools.go registers the read-only routing / upstream tool set: where
// our traffic goes (per remote ASN and per upstream), how each destination is
// reached (all router paths, AS-path, local-pref, RTT per upstream), and the
// health of the BGP sessions themselves. These answer the "who exits where,
// over which path, how fast" questions behind upstream/peering decisions.
//
// Like tools.go, each tool only normalises its args and calls a typed closure
// injected by internal/api; a nil closure skips the tool.

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TopASNQuery is the top_asns filter in primitives (no internal/* imports).
type TopASNQuery struct {
	Hours           int
	Top             int
	Dir             string // "in", "out" or "both" (default)
	ExcludeUpstream string // case-insensitive substring of an interface/transit label to drop, e.g. "grix"
	WithPaths       bool   // annotate each ASN with how the RIB reaches it
}

func registerRoutingTools(srv *mcp.Server, t Tools) {
	if t.TopASNs != nil {
		registerTopASNs(srv, t)
	}
	if t.UpstreamTraffic != nil {
		registerUpstreamTraffic(srv, t)
	}
	if t.RouteLookup != nil {
		registerRouteLookup(srv, t)
	}
	if t.ASNRoutes != nil {
		registerASNRoutes(srv, t)
	}
	if t.TransitOverview != nil {
		registerTransitOverview(srv, t)
	}
	if t.BGPSessions != nil {
		registerBGPSessions(srv, t)
	}
	if t.BGPEvents != nil {
		registerBGPEvents(srv, t)
	}
}

// ── top_asns ──────────────────────────────────────────────────────────────────

type topASNsInput struct {
	Hours           int    `json:"hours,omitempty" jsonschema:"look-back window in hours; default 24, max 720 (30 days). Above 48 the window becomes the last ceil(hours/24) complete UTC days (ending today 00:00 UTC), read from a daily rollup (<1s for 30 days; tail ASNs below a tiny daily share are summed as others) and clamped to the oldest whole day held — use 720 for transit/peering decisions; up to 48 it is exactly now minus hours, scanned from the 5-min timeline (~7s per 24h)"`
	Top             int    `json:"top,omitempty" jsonschema:"how many remote ASNs to return; default 30, max 200"`
	Dir             string `json:"dir,omitempty" jsonschema:"rank by: in, out or both (default both)"`
	ExcludeUpstream string `json:"exclude_upstream,omitempty" jsonschema:"drop bytes carried on upstream interfaces whose name contains this (case-insensitive), e.g. grix to see only transit traffic"`
	WithPaths       *bool  `json:"with_paths,omitempty" jsonschema:"annotate each ASN with its RIB transit + sample AS-path; default true"`
}

func registerTopASNs(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "top_asns",
		Description: "Network-wide top remote ASNs by bytes over the window, each split per upstream interface (in/out bytes and % per upstream, e.g. Synapsecom vs GR-IX) plus how the RIB reaches it today (transit label, AS-path, hop count). The whole-network 'who do we exchange traffic with, and over which upstream' view — use exclude_upstream=grix to see only what transit carries, the input for choosing a second upstream or new peerings. Counts every ASN (no per-host sampling).",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in topASNsInput) (*mcp.CallToolResult, any, error) {
		dir := strings.ToLower(strings.TrimSpace(in.Dir))
		switch dir {
		case "", "both":
			dir = "both"
		case "in", "out":
		default:
			return nil, nil, fmt.Errorf("dir must be in, out or both")
		}
		withPaths := in.WithPaths == nil || *in.WithPaths
		v, err := t.TopASNs(TopASNQuery{
			Hours: in.Hours, Top: in.Top, Dir: dir,
			ExcludeUpstream: strings.TrimSpace(in.ExcludeUpstream), WithPaths: withPaths,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

// ── upstream_traffic ──────────────────────────────────────────────────────────

type upstreamTrafficInput struct {
	Minutes int `json:"minutes,omitempty" jsonschema:"look-back window in minutes; default 60, max 10080 (7d)"`
	Top     int `json:"top,omitempty" jsonschema:"top remote ASNs listed per upstream and direction; default 10"`
}

func registerUpstreamTraffic(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "upstream_traffic",
		Description: "Per-upstream-interface traffic from NetFlow: total and average in/out bits/s over the window, the peak minute, each upstream's share of total, and the top remote ASNs carried on it (the ASN split covers the time since midnight or the last argus restart). Answers 'how loaded is each upstream and who rides on it'. For live SNMP rates use interfaces.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in upstreamTrafficInput) (*mcp.CallToolResult, any, error) {
		v, err := t.UpstreamTraffic(in.Minutes, in.Top)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

// ── route_lookup ──────────────────────────────────────────────────────────────

type routeLookupInput struct {
	Target string `json:"target" jsonschema:"an IP address or a prefix (CIDR) to look up, e.g. 1.1.1.1 or 104.16.0.0/13"`
	Probe  bool   `json:"probe,omitempty" jsonschema:"ping the target IP from each upstream's local address on the router (3 packets each) to compare RTT/loss per path; needs an IP target"`
}

func registerRouteLookup(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "route_lookup",
		Description: "How we reach an IP or prefix: the covering RIB prefix, the best path argus's BGP speaker holds (AS-path, upstream, local-pref, communities) and EVERY path the router has for it (active or candidate, per upstream: next-hop, interface, AS-path, hops, local-pref, MED, communities). With probe=true it also pings the IP from each upstream's local peering address via the router and reports RTT/loss per path plus the fastest one — 'is the path we use the fastest one'. Probing sends a few ICMP packets from the router; nothing else is changed.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in routeLookupInput) (*mcp.CallToolResult, any, error) {
		target := strings.TrimSpace(in.Target)
		if target == "" {
			return nil, nil, errRequired("target")
		}
		v, err := t.RouteLookup(target, in.Probe)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

// ── asn_routes ────────────────────────────────────────────────────────────────

type asnRoutesInput struct {
	ASN   int64 `json:"asn" jsonschema:"origin AS number, e.g. 13335"`
	Limit int   `json:"limit,omitempty" jsonschema:"max prefixes returned; default 50, max 500"`
}

func registerASNRoutes(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "asn_routes",
		Description: "Every prefix an origin ASN announces as seen in our RIB, with the best path per prefix (AS-path, upstream, local-pref, next-hop) and a summary of which upstreams/transits we reach it through and the hop counts. Use with top_asns to see whether a big destination is one hop away or behind a long transit chain.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in asnRoutesInput) (*mcp.CallToolResult, any, error) {
		if in.ASN <= 0 || in.ASN > 4294967295 {
			return nil, nil, errRequired("asn (1..4294967295)")
		}
		v, err := t.ASNRoutes(uint32(in.ASN), in.Limit)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

// ── transit_overview ──────────────────────────────────────────────────────────

func registerTransitOverview(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "transit_overview",
		Description: "The route-watch view: the top 30 inbound ASNs of the last hour joined with the RIB — which transit(s) each is reached through, how many prefixes, and the longest AS-paths. Cached for 2 minutes; no router calls.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		v, err := t.TransitOverview()
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

// ── bgp_sessions / bgp_events ─────────────────────────────────────────────────

func registerBGPSessions(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "bgp_sessions",
		Description: "State of every BGP session on the router (upstreams, IX route servers, our own speaker): established or not, uptime, prefixes received/sent, plus a summary and whether the router answered the last poll.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		v, err := t.BGPSessions()
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}

type bgpEventsInput struct {
	Limit   int    `json:"limit,omitempty" jsonschema:"max events, newest first; default 100, max 500"`
	Session string `json:"session,omitempty" jsonschema:"only this session name (as bgp_sessions lists it)"`
}

func registerBGPEvents(srv *mcp.Server, t Tools) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "bgp_events",
		Description: "BGP session history, newest first: session down/up, flaps, prefix-count changes, router unreachable. The record of how reliable each upstream has been.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in bgpEventsInput) (*mcp.CallToolResult, any, error) {
		limit := in.Limit
		if limit <= 0 {
			limit = 100
		}
		if limit > 500 {
			limit = 500
		}
		v, err := t.BGPEvents(limit, strings.TrimSpace(in.Session))
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(v)
	})
}
