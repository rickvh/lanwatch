// Package netinfo gathers information about the local network environment.
// Gateway, DNS and DHCP discovery read Linux files and degrade to empty values
// elsewhere.
package netinfo

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Iface is a usable network interface (up, non-loopback, with an IPv4 address).
type Iface struct {
	Name  string
	Index int
	IP    net.IP
	Net   *net.IPNet // the interface's IPv4 subnet
	MAC   net.HardwareAddr
}

// Summary describes the network of one interface.
type Summary struct {
	Interface string   `json:"interface"`
	Subnet    string   `json:"subnet"`
	IP        string   `json:"ip"`
	MAC       string   `json:"mac"`
	Gateway   string   `json:"gateway"`
	DHCP      string   `json:"dhcp"`
	DNS       []string `json:"dns"`
	Internet  bool     `json:"internet"`
}

// ListInterfaces returns the interfaces that can be scanned.
func ListInterfaces() ([]Iface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Iface
	for _, ifc := range all {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			out = append(out, Iface{
				Name:  ifc.Name,
				Index: ifc.Index,
				IP:    ipn.IP.To4(),
				Net:   &net.IPNet{IP: ipn.IP.To4().Mask(ipn.Mask), Mask: ipn.Mask},
				MAC:   ifc.HardwareAddr,
			})
			break
		}
	}
	return out, nil
}

// Find returns the interface with the given name.
func Find(name string) (Iface, error) {
	list, err := ListInterfaces()
	if err != nil {
		return Iface{}, err
	}
	for _, i := range list {
		if i.Name == name {
			return i, nil
		}
	}
	return Iface{}, fmt.Errorf("interface %q not found or not usable (needs to be up with an IPv4 address)", name)
}

// DefaultInterface returns the name of the interface holding the default route,
// falling back to the first usable interface.
func DefaultInterface() (string, error) {
	list, err := ListInterfaces()
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", fmt.Errorf("no usable network interface found")
	}
	if routes, err := readRoutes(); err == nil {
		if r, ok := bestDefault(routes); ok {
			for _, i := range list {
				if i.Name == r.Iface {
					return i.Name, nil
				}
			}
		}
	}
	return list[0].Name, nil
}

// Describe builds the network summary for an interface.
func Describe(ifc Iface) Summary {
	s := Summary{
		Interface: ifc.Name,
		Subnet:    ifc.Net.String(),
		IP:        ifc.IP.String(),
		MAC:       ifc.MAC.String(),
		DNS:       DNSServers(),
		Internet:  InternetUp(),
	}
	if routes, err := readRoutes(); err == nil {
		s.Gateway = gatewayFor(routes, ifc.Name)
	}
	s.DHCP = DHCPServer(ifc)
	return s
}

// InternetUp reports whether a TCP connection to a well-known host succeeds.
func InternetUp() bool {
	for _, addr := range []string{"1.1.1.1:443", "8.8.8.8:443"} {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

// ---- routes ----

// Route is one entry of /proc/net/route.
type Route struct {
	Iface   string
	Dest    uint32
	Gateway net.IP
	Metric  int
	Mask    uint32
}

func readRoutes() ([]Route, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseRoutes(f)
}

// ParseRoutes parses the contents of /proc/net/route.
func ParseRoutes(r io.Reader) ([]Route, error) {
	var out []Route
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dest, err1 := strconv.ParseUint(f[1], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		metric, err3 := strconv.Atoi(f[6])
		mask, err4 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		out = append(out, Route{
			Iface:   f[0],
			Dest:    uint32(dest),
			Gateway: net.IPv4(byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24)),
			Metric:  metric,
			Mask:    uint32(mask),
		})
	}
	return out, sc.Err()
}

func isDefault(r Route) bool { return r.Dest == 0 && r.Mask == 0 }

func bestDefault(routes []Route) (Route, bool) {
	var best Route
	found := false
	for _, r := range routes {
		if isDefault(r) && (!found || r.Metric < best.Metric) {
			best, found = r, true
		}
	}
	return best, found
}

func gatewayFor(routes []Route, iface string) string {
	var own []Route
	for _, r := range routes {
		if r.Iface == iface {
			own = append(own, r)
		}
	}
	if r, ok := bestDefault(own); ok {
		return r.Gateway.String()
	}
	return ""
}

// GatewayFor returns the default gateway of an interface from route entries.
func GatewayFor(routes []Route, iface string) string { return gatewayFor(routes, iface) }

// ---- DNS ----

// DNSServers returns the nameservers from /etc/resolv.conf.
func DNSServers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return []string{}
	}
	defer f.Close()
	return ParseResolvConf(f)
}

// ParseResolvConf extracts nameserver addresses.
func ParseResolvConf(r io.Reader) []string {
	out := []string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// ---- DHCP ----

// DHCPServer makes a best-effort lookup of the DHCP server address for an
// interface from lease files. It returns "" when unknown.
func DHCPServer(ifc Iface) string {
	// systemd-networkd
	if f, err := os.Open(filepath.Join("/run/systemd/netif/leases", strconv.Itoa(ifc.Index))); err == nil {
		defer f.Close()
		if v := ParseKeyValue(f, "SERVER_ADDRESS"); v != "" {
			return v
		}
	}
	// NetworkManager (internal DHCP client)
	matches, _ := filepath.Glob("/var/lib/NetworkManager/*-" + ifc.Name + ".lease")
	for _, m := range matches {
		if f, err := os.Open(m); err == nil {
			v := ParseKeyValue(f, "SERVER_ADDRESS")
			f.Close()
			if v != "" {
				return v
			}
		}
	}
	// ISC dhclient
	var files []string
	for _, pat := range []string{"/var/lib/dhcp/*.leases", "/var/lib/dhclient/*.leases", "/var/db/dhclient.leases.*"} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	for _, m := range files {
		if f, err := os.Open(m); err == nil {
			v := ParseDhclientLeases(f, ifc.Name)
			f.Close()
			if v != "" {
				return v
			}
		}
	}
	return ""
}

// ParseKeyValue returns the value of KEY=value in a lease file.
func ParseKeyValue(r io.Reader, key string) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ParseDhclientLeases returns the dhcp-server-identifier of the last lease block
// of the given interface in an ISC dhclient leases file.
func ParseDhclientLeases(r io.Reader, iface string) string {
	var cur, result string
	inBlock := false
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "lease {"):
			inBlock, cur = true, ""
		case line == "}":
			inBlock = false
		case inBlock && strings.HasPrefix(line, "interface "):
			cur = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(line, "interface "), ";"), `"`)
		case inBlock && cur == iface && strings.HasPrefix(line, "option dhcp-server-identifier "):
			result = strings.TrimSuffix(strings.TrimPrefix(line, "option dhcp-server-identifier "), ";")
		}
	}
	return result
}
