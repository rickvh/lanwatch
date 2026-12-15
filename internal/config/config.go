// Package config handles command-line flags and port specifications.
package config

import (
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
)

const (
	// DefaultUDPPorts is used when no -u flag is given.
	DefaultUDPPorts = "53,123,161"
	// DefaultPorts is used when no -p flag is given.
	DefaultPorts = "21,22,23,25,53,80,110,139,143,443,445,3389,5900,8080"
)

// Config is the result of parsing the command line.
type Config struct {
	Ports              []int
	UDPPorts           []int  // may be empty
	Interface          string // empty = auto-detect (default route)
	Method             string // "mac" (own subnet, ARP) or "ip" (all subnets of all interfaces)
	Listen             string
	DB                 string            // SQLite database path
	IfaceDescriptions  map[string]string // interface name -> description
	DeviceDescriptions map[string]string // normalized MAC -> description
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type kvList map[string]string

func (k kvList) String() string { return fmt.Sprint(map[string]string(k)) }
func (k kvList) Set(v string) error {
	key, val, ok := strings.Cut(v, "=")
	key = strings.TrimSpace(key)
	if !ok || key == "" {
		return fmt.Errorf("expected key=value, got %q", v)
	}
	k[key] = strings.TrimSpace(val)
	return nil
}

// Parse parses command-line arguments (without the program name).
func Parse(args []string, out io.Writer) (*Config, error) {
	fs := flag.NewFlagSet("lanwatch", flag.ContinueOnError)
	fs.SetOutput(out)

	var (
		ports   stringList
		udp     string
		iface   string
		listen  string
		dbPath  string
		method  string
		ifDesc  = kvList{}
		devDesc = kvList{}
	)
	fs.Var(&ports, "p", "ports or port ranges to scan, e.g. 22,80,8000-8100 (repeatable; replaces the defaults)")
	fs.Var(&ports, "ports", "same as -p")
	fs.StringVar(&udp, "u", DefaultUDPPorts, "UDP ports to probe, e.g. 53,123,161 (empty = none)")
	fs.StringVar(&udp, "udp-ports", DefaultUDPPorts, "same as -u")
	fs.StringVar(&iface, "I", "", "network interface to scan (default: interface of the default route)")
	fs.StringVar(&iface, "interface", "", "same as -I")
	fs.StringVar(&method, "m", "mac", "scan method: mac (ARP on the interface's subnet) or ip (also probe the subnets of all interfaces)")
	fs.StringVar(&method, "method", "mac", "same as -m")
	fs.StringVar(&listen, "listen", ":8080", "web interface listen address")
	fs.StringVar(&dbPath, "db", "lanwatch.db", "SQLite database file; stores settings, descriptions and device history (saved settings override -i/-p/-I/-m)")
	fs.Var(ifDesc, "describe-interface", "interface description, e.g. eth1=\"VLAN 10\" (repeatable)")
	fs.Var(devDesc, "describe-device", "device description, e.g. aa:bb:cc:dd:ee:ff=\"Printer\" (repeatable)")
	fs.Usage = func() {
		fmt.Fprintf(out, "Usage: lanwatch [options]\n\nOptions:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if method != "mac" && method != "ip" {
		return nil, fmt.Errorf("method must be \"mac\" or \"ip\"")
	}
	if len(ports) == 0 {
		ports = stringList{DefaultPorts}
	}
	parsed, err := ParsePorts(ports)
	if err != nil {
		return nil, err
	}

	udpPorts, err := ParseOptionalPorts(udp)
	if err != nil {
		return nil, err
	}

	devs := map[string]string{}
	for mac, d := range devDesc {
		hw, err := net.ParseMAC(mac)
		if err != nil {
			return nil, fmt.Errorf("--describe-device: invalid MAC %q", mac)
		}
		devs[hw.String()] = d
	}

	return &Config{
		Ports:              parsed,
		UDPPorts:           udpPorts,
		Interface:          iface,
		Method:             method,
		Listen:             listen,
		DB:                 dbPath,
		IfaceDescriptions:  ifDesc,
		DeviceDescriptions: devs,
	}, nil
}

// ParseOptionalPorts is ParsePorts for a single spec that may be empty (no ports).
func ParseOptionalPorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	return ParsePorts([]string{spec})
}

// ParsePorts parses specs such as "22", "80,443" and "8000-8100" into a sorted,
// de-duplicated list. It returns an error if the result would be empty.
func ParsePorts(specs []string) ([]int, error) {
	set := map[int]struct{}{}
	for _, spec := range specs {
		for _, part := range strings.Split(spec, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			lo, hi, err := parseRange(part)
			if err != nil {
				return nil, err
			}
			for p := lo; p <= hi; p++ {
				set[p] = struct{}{}
			}
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no ports specified")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseRange(s string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(s, "-")
	if lo, err = parsePort(a); err != nil {
		return 0, 0, err
	}
	hi = lo
	if isRange {
		if hi, err = parsePort(b); err != nil {
			return 0, 0, err
		}
		if hi < lo {
			return 0, 0, fmt.Errorf("invalid port range %q", s)
		}
	}
	return lo, hi, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q (must be 1-65535)", s)
	}
	return n, nil
}

// FormatPorts renders a sorted port list compactly, collapsing runs of three or
// more into ranges: [22 80 81 82] -> "22,80-82".
func FormatPorts(ports []int) string {
	var parts []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		switch {
		case j-i >= 2:
			parts = append(parts, fmt.Sprintf("%d-%d", ports[i], ports[j]))
		default:
			for k := i; k <= j; k++ {
				parts = append(parts, strconv.Itoa(ports[k]))
			}
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}
