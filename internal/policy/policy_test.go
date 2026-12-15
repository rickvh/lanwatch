package policy

import "testing"

func rule(id int64, dest, proto, ports, action string) Rule {
	r := Rule{ID: id, Source: "eth1", Dest: dest, Proto: proto, Ports: ports, Action: action}
	if err := r.Normalize(); err != nil {
		panic(err)
	}
	return r
}

func TestNormalizeErrors(t *testing.T) {
	bad := []Rule{
		{Source: "", Action: Deny},
		{Source: "a", Action: "maybe"},
		{Source: "a", Action: Deny, Dest: "not-an-ip"},
		{Source: "a", Action: Deny, Proto: "icmp", Ports: "80"},
		{Source: "a", Action: Deny, Proto: "tcp", Ports: "1-65535"},
		{Source: "a", Action: Deny, Proto: "gre"},
	}
	for i, r := range bad {
		if err := r.Normalize(); err == nil {
			t.Errorf("rule %d should be invalid: %+v", i, r)
		}
	}
	r := Rule{Source: "a", Action: "DENY", Dest: " 10.0.10.7/24 ", Ports: "81,80,82"}
	if err := r.Normalize(); err != nil || r.Dest != "10.0.10.0/24" || r.Ports != "80-82" || r.Proto != Any {
		t.Fatalf("normalize: %v %+v", err, r)
	}
}

func TestEvaluate(t *testing.T) {
	rules := []Rule{
		rule(1, "10.0.1.1", "udp", "53", Allow), // DNS must work (answers)
		rule(2, "10.0.1.1", "icmp", "", Allow),  // gateway must ping
		rule(3, "10.0.1.0/24", "any", "", Deny), // nothing else in the server VLAN
		rule(4, "any", "icmp", "", Deny),
	}
	d := ScanData{
		Targets: []string{"10.0.1.1", "10.0.1.5", "10.0.2.9"},
		TCP:     []int{22, 80},
		UDP:     []int{53},
		ICMP:    true,
		Hosts: map[string][]Result{
			"10.0.1.1": {{UDP, 53, Open}, {TCP, 80, Open}}, // ping blocked, tcp/80 open (denied by rule 3)
			"10.0.1.5": {{TCP, 22, Open}, {ICMP, 0, Open}}, // violations
			"10.0.2.9": {{TCP, 22, Open}, {ICMP, 0, Open}}, // ping denied by 4; ssh unclassified
		},
	}
	rep := Evaluate(rules, d)

	want := map[string]int{Violation: 4, Blocked: 1, Unclassified: 1}
	if rep.Violations != want[Violation] || rep.Blocked != want[Blocked] || rep.Unclassified != want[Unclassified] {
		t.Fatalf("counts %+v findings %+v", rep, rep.Findings)
	}
	status := map[int64]string{}
	for _, r := range rep.Rules {
		status[r.ID] = r.Status
	}
	if status[1] != "pass" || status[2] != "fail" || status[3] != "fail" || status[4] != "fail" {
		t.Fatalf("status %v", status)
	}
	if rep.Findings[0].Verdict != Violation || rep.Findings[len(rep.Findings)-1].Verdict != Unclassified {
		t.Fatalf("order %+v", rep.Findings)
	}
}

func TestDenyPassesWhenFilteredOrClosed(t *testing.T) {
	rules := []Rule{rule(1, "10.0.1.0/24", "any", "", Deny)}
	d := ScanData{
		Targets: []string{"10.0.1.5"}, TCP: []int{22}, ICMP: true,
		Hosts: map[string][]Result{"10.0.1.5": {{TCP, 22, Closed}}},
	}
	rep := Evaluate(rules, d)
	if rep.Rules[0].Status != "pass" || len(rep.Findings) != 0 {
		t.Fatalf("%+v", rep)
	}
	// destination never probed: untested, not pass
	rep = Evaluate([]Rule{rule(1, "10.9.9.0/24", "any", "", Deny)}, d)
	if rep.Rules[0].Status != "untested" {
		t.Fatalf("%+v", rep)
	}
}

func TestUDPSilenceIsInconclusive(t *testing.T) {
	rules := []Rule{rule(1, "10.0.1.1", "udp", "123", Allow)}
	d := ScanData{Targets: []string{"10.0.1.1"}, UDP: []int{123}}
	if rep := Evaluate(rules, d); rep.Blocked != 0 || rep.Rules[0].Status != "untested" {
		t.Fatalf("%+v", rep)
	}
}
