package scan

import (
	"context"
	"errors"
	"net"
	"testing"

	"lanwatch/internal/policy"
)

func TestARPRoundTrip(t *testing.T) {
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	f := buildARPRequest(mac, net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 7))
	if len(f) != 42 {
		t.Fatalf("len %d", len(f))
	}
	gotMAC, gotIP, ok := parseARP(f)
	if !ok || gotMAC.String() != mac.String() || gotIP.String() != "10.0.0.1" {
		t.Fatalf("parse: %v %v %v", gotMAC, gotIP, ok)
	}
	if net.IP(f[38:42]).String() != "10.0.0.7" {
		t.Fatal("target ip wrong")
	}
	f[13] = 0x00 // ethertype 0x0800 (IPv4), not ARP any more
	if _, _, ok := parseARP(f); ok {
		t.Fatal("should reject non-ARP")
	}
	if _, _, ok := parseARP(f[:10]); ok {
		t.Fatal("should reject short frame")
	}
}

func TestSubnetHosts(t *testing.T) {
	_, n, _ := net.ParseCIDR("192.168.1.0/24")
	hosts, err := subnetHosts(n)
	if err != nil || len(hosts) != 254 || hosts[0].String() != "192.168.1.1" || hosts[253].String() != "192.168.1.254" {
		t.Fatalf("hosts=%d err=%v", len(hosts), err)
	}
	_, small, _ := net.ParseCIDR("10.0.0.0/30")
	if h, _ := subnetHosts(small); len(h) != 2 {
		t.Fatalf("/30 should have 2 hosts, got %d", len(h))
	}
	_, big, _ := net.ParseCIDR("10.0.0.0/8")
	if _, err := subnetHosts(big); err == nil {
		t.Fatal("/8 must be refused")
	}
	_, p2p, _ := net.ParseCIDR("10.0.0.0/31")
	if _, err := subnetHosts(p2p); err == nil {
		t.Fatal("/31 must be refused")
	}
}

func TestScanPorts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := l.Addr().(*net.TCPAddr).Port

	// find a closed port
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()

	res, _ := prober{}.probeAll(context.Background(), []string{"127.0.0.1"}, []int{open, closed}, nil, false)
	h := res["127.0.0.1"]
	if h == nil || !h.Alive() {
		t.Fatal("host should be alive")
	}
	if got := h.OpenTCP(); len(got) != 1 || got[0] != open {
		t.Fatalf("got %v want [%d]", got, open)
	}
	state := map[int]string{}
	for _, r := range h.Results {
		state[r.Port] = r.State
	}
	if state[open] != policy.Open || state[closed] != policy.Closed {
		t.Fatalf("states %v", state)
	}
}

func TestProbeUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from) // echo
		}
	}()
	open := pc.LocalAddr().(*net.UDPAddr).Port
	pc2, _ := net.ListenPacket("udp", "127.0.0.1:0")
	closed := pc2.LocalAddr().(*net.UDPAddr).Port
	pc2.Close()

	ctx := context.Background()
	if got := (prober{}).probeUDP(ctx, "127.0.0.1", open); got != policy.Open {
		t.Fatalf("open port: %s", got)
	}
	if got := (prober{}).probeUDP(ctx, "127.0.0.1", closed); got != policy.Closed {
		t.Fatalf("closed port: %s", got)
	}
}

func TestLookupHostnames(t *testing.T) {
	old, oldM := lookupAddr, lookupMDNS
	defer func() { lookupAddr, lookupMDNS = old, oldM }()
	lookupMDNS = func(ctx context.Context, ip string) (string, error) {
		switch ip {
		case "10.0.0.2":
			return "ignored.local", nil // DNS wins
		case "10.0.0.3":
			return "phone.local.", nil // DNS has nothing: mDNS used
		}
		return "", errors.New("no answer")
	}
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		switch ip {
		case "10.0.0.2":
			return []string{"printer.lan."}, nil
		case "10.0.0.3":
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		return nil, nil
	}
	got := LookupHostnames(context.Background(), []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"})
	if len(got) != 2 || got["10.0.0.2"] != "printer.lan" || got["10.0.0.3"] != "phone.local" {
		t.Fatalf("got %v", got)
	}
}
