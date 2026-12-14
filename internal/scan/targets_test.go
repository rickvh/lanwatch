package scan

import (
	"net"
	"testing"

	"lanwatch/internal/netinfo"
)

func ifc(name, cidr string) netinfo.Iface {
	ip, n, _ := net.ParseCIDR(cidr)
	return netinfo.Iface{Name: name, IP: ip.To4(), Net: n}
}

func TestIPTargets(t *testing.T) {
	a := ifc("ens18", "192.168.10.5/24")
	all := []netinfo.Iface{a, ifc("ens19", "192.168.20.7/24"), ifc("ens20", "192.168.30.9/24"), ifc("ens21", "192.168.30.10/24")}
	got := ipTargets(a, all, nil)
	// 192.168.20.0/24 minus our .7, 192.168.30.0/24 minus .9 and .10
	if len(got) != 253+252 {
		t.Fatalf("got %d targets", len(got))
	}
	for _, ip := range got {
		if a.Net.Contains(net.ParseIP(ip)) || ip == "192.168.20.7" || ip == "192.168.30.9" {
			t.Fatalf("unexpected target %s", ip)
		}
	}
}
