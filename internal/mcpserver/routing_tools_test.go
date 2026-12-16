package mcpserver

import (
	"strings"
	"testing"
)

// routingHandler registers only the routing tools, with closures that echo
// their normalised arguments back so the tests can check them.
func routingHandler(gotTopASN *TopASNQuery) *Handler {
	return New(Deps{Version: "test", Tools: Tools{
		TopASNs: func(q TopASNQuery) (any, error) {
			*gotTopASN = q
			return map[string]any{"ok": true}, nil
		},
		UpstreamTraffic: func(minutes, top int) (any, error) { return map[string]any{"minutes": minutes}, nil },
		RouteLookup: func(target string, probe bool) (any, error) {
			return map[string]any{"target": target, "probe": probe}, nil
		},
		ASNRoutes:       func(asn uint32, limit int) (any, error) { return map[string]any{"asn": asn}, nil },
		TransitOverview: func() (any, error) { return map[string]any{}, nil },
		BGPSessions:     func() (any, error) { return map[string]any{}, nil },
		BGPEvents: func(limit int, session string) (any, error) {
			return map[string]any{"limit": limit, "session": session}, nil
		},
	}})
}

func callText(t *testing.T, h *Handler, name string, args map[string]any) (string, bool) {
	t.Helper()
	out := rpc(t, h.HTTPHandler(), "tools/call", map[string]any{"name": name, "arguments": args})
	result, _ := out["result"].(map[string]any)
	isErr, _ := result["isError"].(bool)
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		return "", isErr
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text, isErr
}

func TestRoutingToolsListed(t *testing.T) {
	var q TopASNQuery
	out := rpc(t, routingHandler(&q).HTTPHandler(), "tools/list", map[string]any{})
	result, _ := out["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	got := map[string]bool{}
	for _, ti := range tools {
		if m, ok := ti.(map[string]any); ok {
			n, _ := m["name"].(string)
			got[n] = true
		}
	}
	for _, want := range []string{"top_asns", "upstream_traffic", "route_lookup", "asn_routes",
		"transit_overview", "bgp_sessions", "bgp_events"} {
		if !got[want] {
			t.Errorf("tools/list missing %q (got %v)", want, got)
		}
	}
	if got["host_traffic"] {
		t.Errorf("host_traffic advertised without its closure")
	}
}

func TestTopASNsArgs(t *testing.T) {
	var q TopASNQuery
	h := routingHandler(&q)

	// Defaults: dir both, with_paths on.
	if _, isErr := callText(t, h, "top_asns", map[string]any{"exclude_upstream": " grix "}); isErr {
		t.Fatal("unexpected tool error")
	}
	if q.Dir != "both" || !q.WithPaths || q.ExcludeUpstream != "grix" {
		t.Fatalf("defaults not applied: %+v", q)
	}

	if _, isErr := callText(t, h, "top_asns", map[string]any{"dir": "OUT", "with_paths": false, "hours": 48}); isErr {
		t.Fatal("unexpected tool error")
	}
	if q.Dir != "out" || q.WithPaths || q.Hours != 48 {
		t.Fatalf("explicit args lost: %+v", q)
	}

	if _, isErr := callText(t, h, "top_asns", map[string]any{"dir": "sideways"}); !isErr {
		t.Fatal("bad dir must be a tool error")
	}
}

func TestRouteLookupAndEventsArgs(t *testing.T) {
	var q TopASNQuery
	h := routingHandler(&q)

	if _, isErr := callText(t, h, "route_lookup", map[string]any{"target": " "}); !isErr {
		t.Fatal("blank target must be a tool error")
	}
	text, _ := callText(t, h, "route_lookup", map[string]any{"target": " 1.1.1.1 ", "probe": true})
	if !strings.Contains(text, `"target": "1.1.1.1"`) || !strings.Contains(text, `"probe": true`) {
		t.Fatalf("route_lookup args: %s", text)
	}

	if _, isErr := callText(t, h, "asn_routes", map[string]any{"asn": 0}); !isErr {
		t.Fatal("asn 0 must be a tool error")
	}

	text, _ = callText(t, h, "bgp_events", map[string]any{"limit": 9999})
	if !strings.Contains(text, `"limit": 500`) {
		t.Fatalf("bgp_events limit not capped: %s", text)
	}
}
