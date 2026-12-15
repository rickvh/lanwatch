package store

import (
	"lanwatch/internal/policy"
	"testing"
	"time"
)

func find(t *testing.T, devs []DeviceView, mac string) DeviceView {
	t.Helper()
	for _, d := range devs {
		if d.MAC == mac {
			return d
		}
	}
	t.Fatalf("device %s not found", mac)
	return DeviceView{}
}

func TestPresenceAndPortsGoGrey(t *testing.T) {
	s := New()
	t1 := time.Unix(1000, 0)
	t2 := time.Unix(2000, 0)
	t3 := time.Unix(3000, 0)

	s.Update("eth0", t1, []Host{
		{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2", OpenPorts: []int{22, 80}},
		{MAC: "aa:aa:aa:aa:aa:02", IP: "10.0.0.3"},
	})
	// second scan: device 02 gone, device 01 lost port 80
	s.Update("eth0", t2, []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2", OpenPorts: []int{22}}})

	devs := s.Devices("eth0")
	d1 := find(t, devs, "aa:aa:aa:aa:aa:01")
	d2 := find(t, devs, "aa:aa:aa:aa:aa:02")
	if !d1.Present || d2.Present {
		t.Fatalf("presence wrong: d1=%v d2=%v", d1.Present, d2.Present)
	}
	if !d1.FirstSeen.Equal(t1) || !d1.LastSeen.Equal(t2) {
		t.Fatalf("times wrong: %v %v", d1.FirstSeen, d1.LastSeen)
	}
	if !d2.LastSeen.Equal(t1) {
		t.Fatalf("absent device last seen should stay t1, got %v", d2.LastSeen)
	}
	if len(d1.Ports) != 2 || !d1.Ports[0].Open || d1.Ports[1].Open {
		t.Fatalf("ports wrong: %+v", d1.Ports)
	}
	if !d1.Ports[1].LastSeen.Equal(t1) {
		t.Fatalf("grey port last seen should stay t1: %+v", d1.Ports[1])
	}

	// device comes back, port 80 reopens
	s.Update("eth0", t3, []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2", OpenPorts: []int{22, 80}}})
	d1 = find(t, s.Devices("eth0"), "aa:aa:aa:aa:aa:01")
	if !d1.Ports[1].Open || !d1.FirstSeen.Equal(t1) {
		t.Fatalf("expected port 80 open again, first seen kept: %+v", d1)
	}
	if !s.LastScan("eth0").Equal(t3) {
		t.Fatal("last scan not updated")
	}
}

func TestIPChangeKeepsDevice(t *testing.T) {
	s := New()
	s.Update("eth0", time.Unix(1, 0), []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2"}})
	s.Update("eth0", time.Unix(2, 0), []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.9"}})
	devs := s.Devices("eth0")
	if len(devs) != 1 || devs[0].IP != "10.0.0.9" || !devs[0].FirstSeen.Equal(time.Unix(1, 0)) {
		t.Fatalf("unexpected %+v", devs)
	}
}

func TestPerInterfaceHistory(t *testing.T) {
	s := New()
	s.Update("eth0", time.Unix(1, 0), []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2"}})
	s.Update("eth1", time.Unix(2, 0), []Host{{MAC: "bb:bb:bb:bb:bb:01", IP: "10.0.1.2"}})
	if len(s.Devices("eth0")) != 1 || len(s.Devices("eth1")) != 1 || len(s.Devices("eth2")) != 0 {
		t.Fatal("interfaces should not share devices")
	}
	if !s.Devices("eth0")[0].Present {
		t.Fatal("scanning eth1 must not touch eth0 presence")
	}
}

func TestSortByNumericIP(t *testing.T) {
	s := New()
	s.Update("eth0", time.Unix(1, 0), []Host{
		{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.100"},
		{MAC: "aa:aa:aa:aa:aa:02", IP: "10.0.0.9"},
		{MAC: "aa:aa:aa:aa:aa:03", IP: "10.0.0.20"},
	})
	devs := s.Devices("eth0")
	got := []string{devs[0].IP, devs[1].IP, devs[2].IP}
	want := []string{"10.0.0.9", "10.0.0.20", "10.0.0.100"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestDescriptions(t *testing.T) {
	s := New()
	s.SetDeviceDescription("AA:AA:AA:AA:AA:01", "  Printer ")
	s.Update("eth0", time.Unix(1, 0), []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2"}})
	if d := s.Devices("eth0")[0].Description; d != "Printer" {
		t.Fatalf("desc %q", d)
	}
	s.SetDeviceDescription("aa:aa:aa:aa:aa:01", "")
	if d := s.Devices("eth0")[0].Description; d != "" {
		t.Fatalf("desc should be cleared, got %q", d)
	}
	s.SetInterfaceDescription("eth0", "VLAN 10")
	if s.InterfaceDescription("eth0") != "VLAN 10" {
		t.Fatal("iface desc")
	}
}

func TestHostnameAndVendor(t *testing.T) {
	s := New()
	s.Update("eth0", time.Unix(1, 0), []Host{{MAC: "00:00:0c:12:34:56", IP: "10.0.0.2", Hostname: "sw1.lan"}})
	// a failed lookup in the next scan must not erase the known name
	s.Update("eth0", time.Unix(2, 0), []Host{{MAC: "00:00:0c:12:34:56", IP: "10.0.0.2"}})
	d := s.Devices("eth0")[0]
	if d.Hostname != "sw1.lan" {
		t.Fatalf("hostname %q", d.Hostname)
	}
	if d.Vendor == "" {
		t.Fatal("vendor missing")
	}
	// a changed name replaces the old one
	s.Update("eth0", time.Unix(3, 0), []Host{{MAC: "00:00:0c:12:34:56", IP: "10.0.0.2", Hostname: "sw2.lan"}})
	if d := s.Devices("eth0")[0]; d.Hostname != "sw2.lan" {
		t.Fatalf("hostname %q", d.Hostname)
	}
}

func TestPersistence(t *testing.T) {
	path := t.TempDir() + "/test.db"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Unix(1000, 0)
	s.Update("eth0", t1, []Host{{MAC: "aa:aa:aa:aa:aa:01", IP: "10.0.0.2", Hostname: "box", OpenPorts: []int{22}}, {IP: "10.0.1.5"}})
	s.SetDeviceDescription("AA:AA:AA:AA:AA:01", "Printer")
	s.SetInterfaceDescription("eth0", "VLAN 10")
	s.SaveSetting("scan", "{}")
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	devs := s.Devices("eth0")
	if len(devs) != 2 {
		t.Fatalf("got %d devices", len(devs))
	}
	d := find(t, devs, "aa:aa:aa:aa:aa:01")
	if d.Description != "Printer" || d.Hostname != "box" || !d.FirstSeen.Equal(t1) || len(d.Ports) != 1 || !d.Ports[0].Open {
		t.Fatalf("unexpected device %+v", d)
	}
	if s.InterfaceDescription("eth0") != "VLAN 10" || !s.LastScan("eth0").Equal(t1) {
		t.Fatal("interface data not restored")
	}
	if v, ok := s.Setting("scan"); !ok || v != "{}" {
		t.Fatal("setting not restored")
	}
}

func TestRulesPersist(t *testing.T) {
	path := t.TempDir() + "/rules.db"
	s, _ := Open(path)
	a, err := s.AddRule(policy.Rule{Source: "eth1", Dest: "10.0.1.0/24", Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.AddRule(policy.Rule{Source: "eth1", Dest: "10.0.1.1", Proto: "icmp", Action: "allow"})
	s.AddRule(policy.Rule{Source: "eth2", Action: "deny"})
	if _, err := s.AddRule(policy.Rule{Source: "eth1", Action: "nope"}); err == nil {
		t.Fatal("invalid rule accepted")
	}
	s.MoveRule(b.ID, true) // allow before deny
	s.SetScanData("eth1", policy.ScanData{Targets: []string{"10.0.1.1"}, ICMP: true})
	s.Close()

	s, _ = Open(path)
	defer s.Close()
	r := s.Rules("eth1")
	if len(r) != 2 || r[0].ID != b.ID || r[1].ID != a.ID || len(s.Rules("eth2")) != 1 {
		t.Fatalf("rules %+v", r)
	}
	if d, ok := s.ScanData("eth1"); !ok || !d.ICMP || len(d.Targets) != 1 {
		t.Fatalf("scan data %+v", d)
	}
	if err := s.DeleteRule(a.ID); err != nil || len(s.Rules("eth1")) != 1 {
		t.Fatal("delete failed")
	}
	c, _ := s.AddRule(policy.Rule{Source: "eth1", Action: "deny"})
	if c.ID <= b.ID {
		t.Fatalf("ids must keep increasing: %d", c.ID)
	}
}
