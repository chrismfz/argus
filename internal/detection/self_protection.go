package detection

import (
	"net"
	"net/url"
	"sort"
	"strings"
)

// Self-protection: argus' own addresses (the host's interface addresses, the
// BGP listen/router-id/peer, the RouterOS API host) are never blackholed.
// Blackholing the argus host cuts its own BGP session to the router: the
// router drops the keepalives, the hold timer expires, the session comes
// back, the blackhole is announced again — a flap every ~90s until the TTL
// runs out (seen 2026-12-17 after an nmap run from the argus VM).
//
// Kept apart from the exclusions, which LoadProtectedFromDB replaces on every
// reload, so these entries can't be deleted from the UI.

// SelfAddr is one named address of argus' own infrastructure. Value may be an
// IP, a host:port, or a URL (http://84.54.49.1); hostnames are not resolved.
type SelfAddr struct {
	What  string
	Value string
}

// BuildSelfProtected turns named addresses and the host's interface addresses
// into the set for SetSelfProtected (canonical IP → what it is). skipped lists
// the non-empty values that are not literal IPs.
func BuildSelfProtected(named []SelfAddr, ifaceAddrs []net.Addr) (set map[string]string, skipped []string) {
	set = map[string]string{}
	add := func(ip net.IP, what string) {
		k := ip.String()
		if _, ok := set[k]; !ok {
			set[k] = what
		}
	}
	for _, n := range named {
		v := strings.TrimSpace(n.Value)
		if v == "" {
			continue
		}
		if ip := literalIP(v); ip != nil {
			add(ip, n.What)
		} else {
			skipped = append(skipped, n.What+"="+v)
		}
	}
	for _, a := range ifaceAddrs {
		var ip net.IP
		switch x := a.(type) {
		case *net.IPNet:
			ip = x.IP
		case *net.IPAddr:
			ip = x.IP
		}
		if ip != nil && ip.IsGlobalUnicast() {
			add(ip, "host interface")
		}
	}
	return set, skipped
}

// literalIP extracts an IP from "1.2.3.4", "[::1]:179", "1.2.3.4:80" or
// "http://1.2.3.4:8080/path"; nil for a hostname.
func literalIP(v string) net.IP {
	if ip := net.ParseIP(v); ip != nil {
		return ip
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return net.ParseIP(u.Hostname())
		}
		return nil
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		return net.ParseIP(h)
	}
	return nil
}

// SetSelfProtected replaces argus' own protected addresses.
func SetSelfProtected(set map[string]string) {
	m := make(map[string]string, len(set))
	for k, v := range set {
		m[k] = v
	}
	protectedLock.Lock()
	selfIPs = m
	protectedLock.Unlock()
}

// SelfProtectedList returns "ip (what)" for every self-protected address, sorted.
func SelfProtectedList() []string {
	protectedLock.RLock()
	defer protectedLock.RUnlock()
	out := make([]string, 0, len(selfIPs))
	for ip, what := range selfIPs {
		out = append(out, ip+" ("+what+")")
	}
	sort.Strings(out)
	return out
}

// ProtectingSelf returns what ipStr is when it is one of argus' own
// addresses, or "".
func ProtectingSelf(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	protectedLock.RLock()
	defer protectedLock.RUnlock()
	return selfIPs[ip.String()]
}
