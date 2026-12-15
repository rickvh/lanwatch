// Package store keeps the device history (in memory, optionally persisted to SQLite) for each scanned network.
package store

import (
	"database/sql"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"lanwatch/internal/oui"
	"lanwatch/internal/policy"
)

// Host is one device found by a scan.
type Host struct {
	MAC       string // normalized, lower-case; empty if unknown (hosts behind a router)
	IP        string
	Hostname  string // reverse-DNS name, "" if unknown
	OpenPorts []int
}

// PortView is the state of a port on a device.
type PortView struct {
	Port     int       `json:"port"`
	Open     bool      `json:"open"` // seen open in the last scan
	LastSeen time.Time `json:"lastSeen"`
}

// DeviceView is a snapshot of a device, safe to hand to other goroutines.
type DeviceView struct {
	MAC         string     `json:"mac"`
	IP          string     `json:"ip"`
	Hostname    string     `json:"hostname"`
	Vendor      string     `json:"vendor"`
	Description string     `json:"description"`
	FirstSeen   time.Time  `json:"firstSeen"`
	LastSeen    time.Time  `json:"lastSeen"`
	Present     bool       `json:"present"` // seen in the last scan
	Ports       []PortView `json:"ports"`
}

// ipKey prefixes device keys of hosts without a known MAC.
const ipKey = "ip:"

type port struct {
	open bool
	last time.Time
}

type device struct {
	ip       string
	hostname string
	first    time.Time
	last     time.Time
	present  bool
	ports    map[int]*port
}

type network struct {
	devices  map[string]*device
	lastScan time.Time
}

// Store holds per-interface device tables plus user descriptions.
type Store struct {
	mu        sync.RWMutex
	nets      map[string]*network
	ifaceDesc map[string]string
	devDesc   map[string]string // keyed by MAC, shared across interfaces
	db        *sql.DB           // nil = in-memory only

	rules      []policy.Rule // all sources, in evaluation order
	lastRuleID int64
	probes     map[string]policy.ScanData // per interface: results of the last scan
}

func New() *Store {
	return &Store{
		nets:      map[string]*network{},
		ifaceDesc: map[string]string{},
		devDesc:   map[string]string{},
		probes:    map[string]policy.ScanData{},
	}
}

// Update records the outcome of a completed scan of iface taken at time at.
// Devices and ports missing from hosts are kept but marked not present.
func (s *Store) Update(iface string, at time.Time, hosts []Host) {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := s.net(iface)
	for _, d := range n.devices {
		d.present = false
		for _, p := range d.ports {
			p.open = false
		}
	}
	for _, h := range hosts {
		key := h.MAC
		if key == "" {
			key = ipKey + h.IP
		}
		d := n.devices[key]
		if d == nil {
			d = &device{first: at, ports: map[int]*port{}}
			n.devices[key] = d
		}
		d.ip = h.IP
		if h.Hostname != "" { // keep the last known name if a lookup fails
			d.hostname = h.Hostname
		}
		d.last = at
		d.present = true
		for _, num := range h.OpenPorts {
			p := d.ports[num]
			if p == nil {
				p = &port{}
				d.ports[num] = p
			}
			p.open = true
			p.last = at
		}
	}
	n.lastScan = at
	s.persistScan(iface, n)
}

// LastScan returns the completion time of the last scan of iface (zero if none).
func (s *Store) LastScan(iface string) time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if n := s.nets[iface]; n != nil {
		return n.lastScan
	}
	return time.Time{}
}

// Devices returns a snapshot of the devices of iface, ordered by IP address.
func (s *Store) Devices(iface string) []DeviceView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := []DeviceView{}
	n := s.nets[iface]
	if n == nil {
		return out
	}
	for key, d := range n.devices {
		mac := key
		if strings.HasPrefix(key, ipKey) {
			mac = ""
		}
		v := DeviceView{
			MAC:         mac,
			IP:          d.ip,
			Hostname:    d.hostname,
			Vendor:      oui.Vendor(mac),
			Description: s.devDesc[mac],
			FirstSeen:   d.first,
			LastSeen:    d.last,
			Present:     d.present,
			Ports:       make([]PortView, 0, len(d.ports)),
		}
		for num, p := range d.ports {
			v.Ports = append(v.Ports, PortView{Port: num, Open: p.open, LastSeen: p.last})
		}
		sort.Slice(v.Ports, func(i, j int) bool { return v.Ports[i].Port < v.Ports[j].Port })
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return lessIP(out[i].IP, out[j].IP) })
	return out
}

func lessIP(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return a < b
	}
	return x.Less(y)
}

// SetDeviceDescription sets (or, if empty, clears) the description of a device.
func (s *Store) SetDeviceDescription(mac, desc string) {
	mac = strings.ToLower(mac)
	s.setDesc(s.devDesc, mac, desc)
	s.persistDesc("device_desc", "mac", mac, desc)
}

// SetInterfaceDescription sets (or, if empty, clears) the description of an interface.
func (s *Store) SetInterfaceDescription(name, desc string) {
	s.setDesc(s.ifaceDesc, name, desc)
	s.persistDesc("iface_desc", "name", name, desc)
}

// InterfaceDescription returns the description of an interface.
func (s *Store) InterfaceDescription(name string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ifaceDesc[name]
}

func (s *Store) setDesc(m map[string]string, key, desc string) {
	desc = strings.TrimSpace(desc)
	s.mu.Lock()
	defer s.mu.Unlock()
	if desc == "" {
		delete(m, key)
		return
	}
	m[key] = desc
}

func (s *Store) persistDesc(table, col, key, desc string) {
	s.saveDesc(table, col, key, strings.TrimSpace(desc))
}
