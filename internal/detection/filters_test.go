package detection

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestEvaluateRuleEgressUniqueDstIPs(t *testing.T) {
	_, myNet, _ := net.ParseCIDR("84.54.49.0/24")
	myNets := []*net.IPNet{myNet}
	rule := DetectionRule{
		Name:         "smtp_egress_fanout",
		Proto:        "tcp",
		Direction:    "egress",
		DstPort:      25,
		SameSrcIP:    true,
		UniqueDstIPs: 30,
		MinFlows:     40,
		TimeWindow:   "60s",
	}
	now := time.Now().UTC()
	var flows []Flow
	// One of our hosts talking SMTP to 40 different remote MXs…
	for i := 0; i < 40; i++ {
		flows = append(flows, Flow{
			Timestamp: now, SrcIP: "84.54.49.205", DstIP: fmt.Sprintf("203.0.113.%d", i+1),
			SrcPort: uint16(40000 + i), DstPort: 25, Proto: "tcp",
		})
	}
	// …plus noise the rule must ignore: inbound SMTP and another port.
	flows = append(flows,
		Flow{Timestamp: now, SrcIP: "198.51.100.1", DstIP: "84.54.49.205", DstPort: 25, Proto: "tcp"},
		Flow{Timestamp: now, SrcIP: "84.54.49.205", DstIP: "198.51.100.2", DstPort: 443, Proto: "tcp"},
	)

	matched, group := evaluateRule(rule, flows, myNets, nil)
	if !matched {
		t.Fatal("egress rule with unique_dst_ips did not match 40 MXs from one host")
	}
	if len(group) != 40 || group[0].SrcIP != "84.54.49.205" {
		t.Fatalf("matched group: %d flows from %s; want 40 from 84.54.49.205", len(group), group[0].SrcIP)
	}

	// Below the threshold: 20 distinct MXs.
	if matched, _ := evaluateRule(rule, flows[:20], myNets, nil); matched {
		t.Fatal("matched with only 20 distinct destinations")
	}

	// Ingress rules keep requiring a local destination.
	ingress := DetectionRule{Name: "in", Proto: "tcp", Direction: "ingress", UniqueDstIPs: 1, MinFlows: 1, TimeWindow: "60s"}
	if matched, _ := evaluateRule(ingress, flows[:40], myNets, nil); matched {
		t.Fatal("ingress rule matched outbound flows")
	}
}

// sshSynFlows builds n SYN flows from src to one of our hosts on port 22.
func sshSynFlows(src string, n int) []Flow {
	now := time.Now().UTC()
	out := make([]Flow, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, Flow{
			Timestamp: now, SrcIP: src, DstIP: "84.54.49.35",
			SrcPort: uint16(50000 + i), DstPort: 22, Proto: "tcp", TCPFlags: 0x02,
		})
	}
	return out
}

func slowSynSSHRule() DetectionRule {
	return DetectionRule{
		Name: "slow_syn_scan_ssh", Proto: "tcp", Direction: "ingress",
		DstPort: []interface{}{22, 65535}, TCPFlags: "SYN",
		SameDstIP: true, MinFlows: 20, TimeWindow: "60s",
	}
}

func TestEvaluateRuleExcludeSrcCountries(t *testing.T) {
	_, myNet, _ := net.ParseCIDR("84.54.49.0/24")
	myNets := []*net.IPNet{myNet}
	geo := map[string]string{"130.43.19.195": "GR", "113.98.254.50": "CN"}
	lookups := 0
	countryOf := func(ip string) string { lookups++; return geo[ip] }

	rule := slowSynSSHRule()
	rule.ExcludeSrcCountries = []string{" gr "} // normalised: trimmed, case-insensitive

	// A Greek customer's deploy tool: excluded, one lookup for 25 flows.
	if matched, _ := evaluateRule(rule, sshSynFlows("130.43.19.195", 25), myNets, countryOf); matched {
		t.Fatal("GR source matched despite exclude_src_countries: [GR]")
	}
	if lookups != 1 {
		t.Fatalf("GeoIP lookups = %d; want 1 (cached per source)", lookups)
	}

	// A Chinese brute-forcer next to it still matches.
	flows := append(sshSynFlows("130.43.19.195", 25), sshSynFlows("113.98.254.50", 20)...)
	matched, group := evaluateRule(rule, flows, myNets, countryOf)
	if !matched || group[0].SrcIP != "113.98.254.50" {
		t.Fatalf("CN source: matched=%v; want a match on 113.98.254.50", matched)
	}

	// Unknown country (no GeoIP data) is never excluded: fail open.
	if matched, _ := evaluateRule(rule, sshSynFlows("198.51.100.7", 20), myNets, countryOf); !matched {
		t.Fatal("source with unknown country was excluded")
	}

	// No GeoIP lookup at all: the rule keeps detecting.
	if matched, _ := evaluateRule(rule, sshSynFlows("130.43.19.195", 20), myNets, nil); !matched {
		t.Fatal("rule stopped matching without a GeoIP lookup")
	}

	// Without the knob the GR source matches as before.
	if matched, _ := evaluateRule(slowSynSSHRule(), sshSynFlows("130.43.19.195", 20), myNets, countryOf); !matched {
		t.Fatal("rule without exclude_src_countries did not match")
	}
}

func TestEvaluateRuleExcludeIPs(t *testing.T) {
	_, myNet, _ := net.ParseCIDR("84.54.49.0/24")
	myNets := []*net.IPNet{myNet}

	rule := slowSynSSHRule()
	rule.ExcludeSrcIPs = []string{"130.43.19.195"}
	if matched, _ := evaluateRule(rule, sshSynFlows("130.43.19.195", 25), myNets, nil); matched {
		t.Fatal("exclude_src_ips did not exclude the source")
	}

	rule = slowSynSSHRule()
	rule.ExcludeDstIPs = []string{"84.54.49.35"}
	if matched, _ := evaluateRule(rule, sshSynFlows("130.43.19.195", 25), myNets, nil); matched {
		t.Fatal("exclude_dst_ips did not exclude the destination")
	}
}
