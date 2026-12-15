package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"lanwatch/internal/config"
	"lanwatch/internal/netinfo"
	"lanwatch/internal/policy"
	"lanwatch/internal/store"
)

// Settings are the runtime-editable scan settings.
type Settings struct {
	Ports     []int
	UDPPorts  []int // may be empty
	Interface string
	Method    string   // MethodMAC or MethodIP
	Exclude   []string // interfaces left out of an IP scan (the selected one is always scanned)
}

// Scan methods.
const (
	// MethodMAC sweeps the selected interface's own subnet with ARP.
	MethodMAC = "mac"
	// MethodIP additionally probes every address in the subnets of all
	// interfaces, always sending from the selected interface.
	MethodIP = "ip"
)

// State is a snapshot of the scanner for the UI.
type State struct {
	Settings Settings
	Scanning bool
	Err      string // error of the last scan attempt, if any
	Summary  netinfo.Summary
}

// Scanner runs scans periodically and records results in a Store.
type Scanner struct {
	store *store.Store

	// Sweep discovers neighbors; replaceable in tests.
	Sweep func(ctx context.Context, ifc netinfo.Iface) ([]Neighbor, error)

	mu       sync.Mutex
	settings Settings
	scanning bool
	cancel   context.CancelFunc
	lastErr  string
	summary  netinfo.Summary
	trigger  chan struct{}
}

// New creates a scanner. An empty cfg.Interface selects the default-route interface.
func New(cfg *config.Config, st *store.Store) (*Scanner, error) {
	name := cfg.Interface
	if name == "" {
		var err error
		if name, err = netinfo.DefaultInterface(); err != nil {
			return nil, err
		}
	}
	initial := Settings{Ports: cfg.Ports, UDPPorts: cfg.UDPPorts, Interface: name, Method: cfg.Method}
	if saved, ok := loadSettings(st); ok {
		initial = saved
		name = saved.Interface
	}
	ifc, err := netinfo.Find(name)
	if err != nil {
		return nil, err
	}
	s := &Scanner{
		store:    st,
		Sweep:    ARPSweep,
		settings: initial,
		trigger:  make(chan struct{}, 1),
		summary:  netinfo.Summary{Interface: name, Subnet: ifc.Net.String(), IP: ifc.IP.String(), MAC: ifc.MAC.String(), DNS: []string{}},
	}
	return s, nil
}

// State returns a snapshot of the scanner state.
func (s *Scanner) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Settings: s.settings, Scanning: s.scanning, Err: s.lastErr, Summary: s.summary}
	st.Settings.Ports = append([]int(nil), s.settings.Ports...)
	st.Settings.UDPPorts = append([]int(nil), s.settings.UDPPorts...)
	st.Settings.Exclude = append([]string(nil), s.settings.Exclude...)
	return st
}

// Apply validates and applies new settings. Switching interface cancels a
// running scan; it never starts one (scans are manual, see Scan). New ports are
// used from the next scan on.
func (s *Scanner) Apply(n Settings) error {
	if len(n.Ports) == 0 {
		return fmt.Errorf("at least one port is required")
	}
	if n.Method == "" {
		n.Method = MethodMAC
	}
	if n.Method != MethodMAC && n.Method != MethodIP {
		return fmt.Errorf("unknown scan method %q", n.Method)
	}
	ifc, err := netinfo.Find(n.Interface)
	if err != nil {
		return err
	}

	s.mu.Lock()
	old := s.settings
	s.settings = n
	switched := n.Interface != old.Interface
	if switched {
		s.summary = netinfo.Summary{Interface: n.Interface, DNS: []string{}}
		if s.cancel != nil {
			s.cancel()
		}
	}
	s.mu.Unlock()
	saveSettings(s.store, n)

	if switched {
		go s.refreshSummary(ifc)
	}
	return nil
}

// ErrBusy is returned by Scan while a scan is already running.
var ErrBusy = errors.New("a scan is already running")

// Scan requests a scan with the current settings. It returns at once; the
// scan runs in the background (see State().Scanning).
func (s *Scanner) Scan() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanning {
		return ErrBusy
	}
	s.scanning = true
	s.lastErr = ""
	select {
	case s.trigger <- struct{}{}:
	default:
	}
	return nil
}

// refreshSummary updates the network summary (the internet check can be slow).
func (s *Scanner) refreshSummary(ifc netinfo.Iface) {
	sum := netinfo.Describe(ifc)
	s.mu.Lock()
	if s.settings.Interface == sum.Interface {
		s.summary = sum
	}
	s.mu.Unlock()
}

func sameSet(a, b []string) bool {
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	n := 0
	for _, x := range b {
		if !m[x] {
			return false
		}
		n++
	}
	return n == len(m)
}

// Run performs the scans requested through Scan until ctx is cancelled.
func (s *Scanner) Run(ctx context.Context) {
	s.mu.Lock()
	name := s.settings.Interface
	s.mu.Unlock()
	if ifc, err := netinfo.Find(name); err == nil {
		go s.refreshSummary(ifc)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.trigger:
			s.cycle(ctx)
		}
	}
}

func (s *Scanner) cycle(ctx context.Context) {
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	s.mu.Lock()
	set := s.settings
	s.scanning = true
	s.cancel = cancel
	s.mu.Unlock()

	err := s.scanOnce(scanCtx, set)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanning = false
	s.cancel = nil
	switch {
	case err != nil && scanCtx.Err() != nil:
		// cancelled (interface switched or shutdown): not an error
	case err != nil:
		log.Printf("scan of %s failed: %v", set.Interface, err)
		s.lastErr = err.Error()
	default:
		s.lastErr = ""
	}
}

func (s *Scanner) scanOnce(ctx context.Context, set Settings) error {
	ifc, err := netinfo.Find(set.Interface)
	if err != nil {
		return err
	}

	go s.refreshSummary(ifc) // keep the network summary current

	neighbors, err := s.Sweep(ctx, ifc)
	if err != nil {
		return err
	}
	var (
		pr      = prober{}
		targets []string // extra addresses (other subnets) to discover by probing
	)
	if set.Method == MethodIP {
		all, err := netinfo.ListInterfaces()
		if err != nil {
			return err
		}
		pr = prober{ifc: &ifc}
		targets = ipTargets(ifc, all, set.Exclude)
	}

	// Ports named by this interface's policy rules are probed as well.
	tcp, udp := set.Ports, set.UDPPorts
	for _, r := range s.store.Rules(set.Interface) {
		switch r.Proto {
		case policy.TCP:
			tcp = mergePorts(tcp, r.PortList())
		case policy.UDP:
			udp = mergePorts(udp, r.PortList())
		case policy.Any:
			tcp = mergePorts(tcp, r.PortList())
			udp = mergePorts(udp, r.PortList())
		}
	}

	log.Printf("scan of %s (%s method): %d host(s) found by ARP, %d extra address(es) to probe", set.Interface, set.Method, len(neighbors), len(targets))

	// Probe the on-link hosts found by ARP and every extra address. Hosts in
	// other subnets have no MAC we can see: they count as found when they
	// answer anything (connect, refuse, ping, UDP reply).
	probed := make([]string, 0, len(neighbors)+len(targets))
	onLink := map[string]bool{}
	for _, n := range neighbors {
		probed = append(probed, n.IP)
		onLink[n.IP] = true
	}
	probed = append(probed, targets...)
	results, icmpOK := pr.probeAll(ctx, probed, tcp, udp, true)
	if err := ctx.Err(); err != nil {
		return err // incomplete: do not record
	}
	if !icmpOK {
		log.Printf("scan of %s: ping unavailable (needs raw socket / NET_RAW); ICMP not tested", set.Interface)
	}
	for _, ip := range targets {
		if results[ip] != nil {
			neighbors = append(neighbors, Neighbor{IP: ip})
		}
	}

	ips := make([]string, len(neighbors))
	for i, n := range neighbors {
		ips[i] = n.IP
	}
	names := LookupHostnames(ctx, ips)
	if err := ctx.Err(); err != nil {
		return err
	}

	now := time.Now()
	hosts := make([]store.Host, len(neighbors))
	data := policy.ScanData{At: now, Targets: probed, TCP: tcp, UDP: udp, ICMP: icmpOK, Hosts: map[string][]policy.Result{}}
	for i, n := range neighbors {
		h := store.Host{MAC: n.MAC, IP: n.IP, Hostname: names[n.IP]}
		if r := results[n.IP]; r != nil {
			h.OpenPorts = r.OpenTCP()
		}
		hosts[i] = h
	}
	for ip, r := range results {
		data.Hosts[ip] = r.Results
	}
	s.store.SetScanData(set.Interface, data)
	s.store.Update(set.Interface, now, hosts)
	return nil
}

// mergePorts returns the sorted union of two port lists.
func mergePorts(a, b []int) []int {
	if len(b) == 0 {
		return a
	}
	set := map[int]bool{}
	for _, p := range a {
		set[p] = true
	}
	for _, p := range b {
		set[p] = true
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

const settingsKey = "scan"

type savedSettings struct {
	Ports     []int    `json:"ports"`
	UDPPorts  []int    `json:"udpPorts"`
	Interface string   `json:"interface"`
	Method    string   `json:"method"`
	Exclude   []string `json:"exclude"`
}

func saveSettings(st *store.Store, n Settings) {
	b, _ := json.Marshal(savedSettings(n))
	st.SaveSetting(settingsKey, string(b))
}

// loadSettings returns previously saved settings if they are still usable
// (the interface may have disappeared since).
func loadSettings(st *store.Store) (Settings, bool) {
	v, ok := st.Setting(settingsKey)
	if !ok {
		return Settings{}, false
	}
	var sv savedSettings
	if err := json.Unmarshal([]byte(v), &sv); err != nil {
		log.Printf("ignoring saved settings: %v", err)
		return Settings{}, false
	}
	n := Settings(sv)
	if len(n.Ports) == 0 || (n.Method != MethodMAC && n.Method != MethodIP) {
		return Settings{}, false
	}
	if _, err := netinfo.Find(n.Interface); err != nil {
		log.Printf("ignoring saved settings: %v", err)
		return Settings{}, false
	}
	return n, true
}
