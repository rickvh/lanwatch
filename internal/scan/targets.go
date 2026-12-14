package scan

import (
	"log"

	"lanwatch/internal/netinfo"
)

// ipTargets lists every host address in the subnets of all interfaces, except
// the subnet of from itself (that one is covered by the ARP sweep) and the
// addresses of this machine. Interfaces named in exclude are left out. Oversized subnets are skipped.
func ipTargets(from netinfo.Iface, all []netinfo.Iface, exclude []string) []string {
	skip := map[string]bool{}
	for _, n := range exclude {
		skip[n] = true
	}
	own := map[string]bool{}
	seen := map[string]bool{from.Net.String(): true}
	for _, i := range all {
		own[i.IP.String()] = true
	}
	var out []string
	for _, i := range all {
		cidr := i.Net.String()
		if seen[cidr] || skip[i.Name] {
			continue
		}
		seen[cidr] = true
		hosts, err := subnetHosts(i.Net)
		if err != nil {
			log.Printf("ip scan: skipping %s (%s): %v", i.Name, cidr, err)
			continue
		}
		for _, h := range hosts {
			if !own[h.String()] && !from.Net.Contains(h) {
				out = append(out, h.String())
			}
		}
	}
	return out
}
