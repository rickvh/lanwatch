// Package policy holds firewall/VLAN expectations ("from VLAN A, host X must
// not be reachable") and checks scan results against them.
package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"lanwatch/internal/config"
)

// Rule actions, protocols and probe states.
const (
	Allow = "allow"
	Deny  = "deny"

	Any  = "any"
	TCP  = "tcp"
	UDP  = "udp"
	ICMP = "icmp"

	Open     = "open"     // TCP connect accepted, UDP/ICMP answered
	Closed   = "closed"   // actively refused (RST / ICMP port unreachable)
	Filtered = "filtered" // no answer at all: dropped by a firewall (or host down)

	// MaxRulePorts bounds the ports a single rule can name, as every one of
	// them is probed on every host.
	MaxRulePorts = 1024
)

// Rule is one expectation about traffic from the Source interface (VLAN).
// Rules are evaluated in order; the first one matching a probe decides.
type Rule struct {
	ID      int64  `json:"id"`
	Source  string `json:"source"`  // interface the probes are sent from
	Dest    string `json:"dest"`    // "any", an IP address or a CIDR
	Proto   string `json:"proto"`   // any, tcp, udp, icmp
	Ports   string `json:"ports"`   // "" = any port; e.g. "22,80,8000-8100"
	Action  string `json:"action"`  // allow or deny
	Comment string `json:"comment"` // free text
}

// Normalize trims the rule and validates it.
func (r *Rule) Normalize() error {
	r.Source = strings.TrimSpace(r.Source)
	r.Dest = strings.ToLower(strings.TrimSpace(r.Dest))
	r.Proto = strings.ToLower(strings.TrimSpace(r.Proto))
	r.Ports = strings.TrimSpace(r.Ports)
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.Comment = strings.TrimSpace(r.Comment)

	if r.Source == "" {
		return fmt.Errorf("source interface is required")
	}
	if r.Dest == "" {
		r.Dest = Any
	}
	if r.Dest != Any {
		p, err := parseDest(r.Dest)
		if err != nil {
			return fmt.Errorf("invalid destination %q (use any, an IP address or a CIDR such as 10.0.10.0/24)", r.Dest)
		}
		if p.IsSingleIP() {
			r.Dest = p.Addr().String()
		} else {
			r.Dest = p.String()
		}
	}
	if r.Proto == "" {
		r.Proto = Any
	}
	switch r.Proto {
	case Any, TCP, UDP, ICMP:
	default:
		return fmt.Errorf("protocol must be any, tcp, udp or icmp")
	}
	if r.Action != Allow && r.Action != Deny {
		return fmt.Errorf("action must be allow or deny")
	}
	if r.Proto == ICMP && r.Ports != "" {
		return fmt.Errorf("ports do not apply to icmp")
	}
	if r.Ports != "" {
		ports, err := config.ParsePorts([]string{r.Ports})
		if err != nil {
			return err
		}
		if len(ports) > MaxRulePorts {
			return fmt.Errorf("a rule can name at most %d ports; leave ports empty to check the configured scan ports", MaxRulePorts)
		}
		r.Ports = config.FormatPorts(ports)
	}
	return nil
}

func parseDest(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// PortList returns the ports the rule names (nil = any).
func (r Rule) PortList() []int {
	if r.Ports == "" {
		return nil
	}
	p, _ := config.ParsePorts([]string{r.Ports})
	return p
}

// Explicit reports whether the rule names something concrete enough to
// require it to be reachable (allow) - a port or ICMP.
func (r Rule) explicit() bool { return r.Ports != "" || r.Proto == ICMP }

func (r Rule) matches(ip netip.Addr, proto string, port int) bool {
	if r.Dest != Any {
		p, err := parseDest(r.Dest)
		if err != nil || !p.Contains(ip) {
			return false
		}
	}
	switch {
	case proto == ICMP:
		return r.Proto == Any && r.Ports == "" || r.Proto == ICMP
	case r.Proto != Any && r.Proto != proto:
		return false
	}
	if r.Ports == "" {
		return true
	}
	for _, p := range r.PortList() {
		if p == port {
			return true
		}
	}
	return false
}

// Result is one answer received while probing a host. Probes that got no
// answer are not recorded: they are "filtered".
type Result struct {
	Proto string `json:"p"`
	Port  int    `json:"n"` // 0 for icmp
	State string `json:"s"` // Open or Closed
}

// ScanData is what a scan of one interface found.
type ScanData struct {
	At      time.Time           `json:"at"`
	Targets []string            `json:"targets"` // every host probed
	TCP     []int               `json:"tcp"`     // every TCP port probed on each target
	UDP     []int               `json:"udp"`
	ICMP    bool                `json:"icmp"` // whether ping was possible
	Hosts   map[string][]Result `json:"hosts"`
}

func (d ScanData) state(ip, proto string, port int) string {
	for _, r := range d.Hosts[ip] {
		if r.Proto == proto && r.Port == port {
			return r.State
		}
	}
	return Filtered
}

// Verdicts of a finding.
const (
	Violation    = "violation"    // reachable although denied
	Blocked      = "blocked"      // not reachable although allowed
	Unclassified = "unclassified" // reachable and covered by no rule
)

// Finding is a probe whose outcome is not as the policy expects.
type Finding struct {
	Verdict string `json:"verdict"`
	RuleID  int64  `json:"ruleId"` // 0 if no rule matched
	IP      string `json:"ip"`
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	State   string `json:"state"`
}

// RuleResult is the outcome of one rule.
type RuleResult struct {
	ID       int64  `json:"id"`
	Status   string `json:"status"` // pass, fail or untested
	Checks   int    `json:"checks"`
	Failures int    `json:"failures"`
}

// Report is the policy evaluated against a scan.
type Report struct {
	Rules        []RuleResult `json:"rules"`
	Findings     []Finding    `json:"findings"`
	Violations   int          `json:"violations"`
	Blocked      int          `json:"blocked"`
	Unclassified int          `json:"unclassified"`
}

// Evaluate checks the scan data against rules (all of one source, in order).
func Evaluate(rules []Rule, d ScanData) Report {
	rep := Report{Rules: make([]RuleResult, len(rules)), Findings: []Finding{}}
	for i, r := range rules {
		rep.Rules[i].ID = r.ID
	}

	type probe struct {
		proto string
		port  int
	}
	var probes []probe
	if d.ICMP {
		probes = append(probes, probe{ICMP, 0})
	}
	for _, p := range d.TCP {
		probes = append(probes, probe{TCP, p})
	}
	for _, p := range d.UDP {
		probes = append(probes, probe{UDP, p})
	}

	for _, t := range d.Targets {
		ip, err := netip.ParseAddr(t)
		if err != nil {
			continue
		}
		for _, p := range probes {
			state := d.state(t, p.proto, p.port)
			idx := -1
			for i, r := range rules {
				if r.matches(ip, p.proto, p.port) {
					idx = i
					break
				}
			}
			f := Finding{IP: t, Proto: p.proto, Port: p.port, State: state}
			if idx < 0 {
				if state == Open {
					f.Verdict = Unclassified
					rep.Findings = append(rep.Findings, f)
				}
				continue
			}
			r, res := rules[idx], &rep.Rules[idx]
			f.RuleID = r.ID
			switch {
			case r.Action == Deny:
				res.Checks++
				if state == Open {
					res.Failures++
					f.Verdict = Violation
					rep.Findings = append(rep.Findings, f)
				}
			case state == Open:
				res.Checks++
			case r.explicit() && !(p.proto == UDP && state == Filtered):
				// UDP gives no answer to most probes, so silence proves nothing.
				res.Checks++
				res.Failures++
				f.Verdict = Blocked
				rep.Findings = append(rep.Findings, f)
			}
		}
	}

	for i := range rep.Rules {
		switch res := &rep.Rules[i]; {
		case res.Failures > 0:
			res.Status = "fail"
		case res.Checks > 0:
			res.Status = "pass"
		default:
			res.Status = "untested"
		}
	}
	rank := map[string]int{Violation: 0, Blocked: 1, Unclassified: 2}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Verdict != b.Verdict {
			return rank[a.Verdict] < rank[b.Verdict]
		}
		x, y := netip.MustParseAddr(a.IP), netip.MustParseAddr(b.IP)
		if x != y {
			return x.Less(y)
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.Port < b.Port
	})
	for _, f := range rep.Findings {
		switch f.Verdict {
		case Violation:
			rep.Violations++
		case Blocked:
			rep.Blocked++
		case Unclassified:
			rep.Unclassified++
		}
	}
	return rep
}
