package main

import (
	"log"
	"net"
	"strings"

	"argus/internal/config"
	"argus/internal/detection"
)

// setSelfProtection puts argus' own addresses on the protection list
// (self_protection.enabled), so no rule can blackhole argus itself.
func setSelfProtection(cfg *config.Config) {
	l := cfg.BGP.Listener
	named := []detection.SelfAddr{
		{What: "bgp listen_ip", Value: l.ListenIP},
		{What: "bgp router_id", Value: l.RouterID},
		{What: "bgp peer_ip", Value: l.PeerIP},
	}
	if cfg.RouterOS.Enabled {
		named = append(named, detection.SelfAddr{What: "routeros address", Value: cfg.RouterOS.Address})
	}
	ifaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		log.Printf("[SAFEGUARD] self-protection: reading interface addresses failed: %v", err)
	}
	set, skipped := detection.BuildSelfProtected(named, ifaceAddrs)
	detection.SetSelfProtected(set)
	log.Printf("[SAFEGUARD] self-protection: %s", strings.Join(detection.SelfProtectedList(), ", "))
	for _, s := range skipped {
		log.Printf("[SAFEGUARD] self-protection: %s is not a literal IP, not protected (add it to the protection list)", s)
	}
}
