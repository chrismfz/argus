package detection

import (
	"net"
	"strings"
	"testing"
)

func TestBuildSelfProtected(t *testing.T) {
	named := []SelfAddr{
		{What: "bgp listen_ip", Value: "116.203.217.190"},
		{What: "bgp router_id", Value: "116.203.217.190"}, // duplicate keeps the first name
		{What: "bgp peer_ip", Value: " 84.54.49.1 "},
		{What: "routeros address", Value: "https://[2001:db8::1]:8443/rest"},
		{What: "host:port", Value: "198.51.100.7:179"},
		{What: "hostname", Value: "http://router.example.net"},
		{What: "empty", Value: ""},
	}
	ifaces := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("2a01:4f8::abcd"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("116.203.217.190"), Mask: net.CIDRMask(32, 32)},
	}
	set, skipped := BuildSelfProtected(named, ifaces)

	want := map[string]string{
		"116.203.217.190": "bgp listen_ip",
		"84.54.49.1":      "bgp peer_ip",
		"2001:db8::1":     "routeros address",
		"198.51.100.7":    "host:port",
		"2a01:4f8::abcd":  "host interface",
	}
	if len(set) != len(want) {
		t.Fatalf("set = %v, want %v", set, want)
	}
	for ip, what := range want {
		if set[ip] != what {
			t.Errorf("set[%s] = %q, want %q", ip, set[ip], what)
		}
	}
	if len(skipped) != 1 || !strings.HasPrefix(skipped[0], "hostname=") {
		t.Errorf("skipped = %v, want the hostname only", skipped)
	}
}

func TestSelfProtectedBlocksBlackhole(t *testing.T) {
	protectedLock.RLock()
	oldIPs, oldPrefixes := protectedIPs, protectedPrefixes
	protectedLock.RUnlock()
	t.Cleanup(func() {
		SetSelfProtected(nil)
		protectedLock.Lock()
		protectedIPs, protectedPrefixes = oldIPs, oldPrefixes
		protectedLock.Unlock()
	})
	SetSelfProtected(map[string]string{"116.203.217.190": "bgp listen_ip", "2001:db8::1": "host interface"})

	ok, why := ShouldExecuteBlackhole("generic_scanner", "116.203.217.190")
	if ok || !strings.Contains(why, "argus itself: bgp listen_ip") {
		t.Fatalf("ShouldExecuteBlackhole = %v, %q; want skipped as argus itself", ok, why)
	}
	// Non-canonical IPv6 spelling still matches.
	if !IsProtected("2001:0db8:0:0::1") {
		t.Error("IsProtected(non-canonical v6) = false")
	}
	if IsProtected("116.203.217.191") {
		t.Error("neighbouring address protected")
	}
	// Self entries survive a protection-list reload from the file/DB path.
	protectedLock.Lock()
	protectedIPs = map[string]struct{}{}
	protectedPrefixes = nil
	protectedLock.Unlock()
	if !IsProtected("116.203.217.190") {
		t.Error("self entry lost after exclusions were replaced")
	}
}
