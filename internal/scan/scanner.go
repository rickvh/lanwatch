package scan

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"lanwatch/internal/config"
	"lanwatch/internal/netinfo"
	"lanwatch/internal/store"
)

// Settings are the runtime-editable scan settings.
type Settings struct {
	Interval  int // seconds
	Ports     []int
	Interface string
}

// State is a snapshot of the scanner for the UI.
type State struct {
	Settings Settings
	Scanning bool
	NextScan time.Time // zero while a scan is running
	Err      string    // error of the last scan attempt, if any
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
	lastEnd  time.Time
	nextScan time.Time
	lastErr  string
	summary  netinfo.Summary
	wake     chan struct{}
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
	ifc, err := netinfo.Find(name)
	if err != nil {
		return nil, err
	}
	s := &Scanner{
		store:    st,
		Sweep:    ARPSweep,
		settings: Settings{Interval: cfg.Interval, Ports: cfg.Ports, Interface: name},
		wake:     make(chan struct{}, 1),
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
	if !s.scanning {
		st.NextScan = s.nextScan
	}
	return st
}

// Apply validates and applies new settings. Switching interface cancels the
// running scan and starts a new one immediately; a new interval re-arms the
// timer; new ports are used from the next scan on.
func (s *Scanner) Apply(n Settings) error {
	if n.Interval < config.MinInterval {
		return fmt.Errorf("interval must be at least %d seconds", config.MinInterval)
	}
	if len(n.Ports) == 0 {
		return fmt.Errorf("at least one port is required")
	}
	if _, err := netinfo.Find(n.Interface); err != nil {
		return err
	}

	s.mu.Lock()
	old := s.settings
	s.settings = n
	switch {
	case n.Interface != old.Interface:
		s.nextScan = time.Now()
		s.summary = netinfo.Summary{Interface: n.Interface, DNS: []string{}}
		if s.cancel != nil {
			s.cancel()
		}
	case n.Interval != old.Interval && !s.scanning:
		s.nextScan = s.lastEnd.Add(time.Duration(n.Interval) * time.Second)
	}
	s.mu.Unlock()

	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run scans until ctx is cancelled.
func (s *Scanner) Run(ctx context.Context) {
	for {
		s.cycle(ctx)

		for {
			s.mu.Lock()
			wait := time.Until(s.nextScan)
			s.mu.Unlock()
			if wait <= 0 {
				break
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-s.wake:
				t.Stop()
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			return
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
	s.lastEnd = time.Now()
	switch {
	case err != nil && ctx.Err() == nil && scanCtx.Err() != nil:
		// cancelled because the interface was switched: restart at once
		s.nextScan = time.Now()
	case err != nil:
		log.Printf("scan of %s failed: %v", set.Interface, err)
		s.lastErr = err.Error()
		s.nextScan = time.Now().Add(time.Duration(s.settings.Interval) * time.Second)
	default:
		s.lastErr = ""
		s.nextScan = time.Now().Add(time.Duration(s.settings.Interval) * time.Second)
	}
}

func (s *Scanner) scanOnce(ctx context.Context, set Settings) error {
	ifc, err := netinfo.Find(set.Interface)
	if err != nil {
		return err
	}

	// Refresh the network summary alongside the scan (the internet check can be slow).
	go func() {
		sum := netinfo.Describe(ifc)
		s.mu.Lock()
		if s.settings.Interface == sum.Interface {
			s.summary = sum
		}
		s.mu.Unlock()
	}()

	neighbors, err := s.Sweep(ctx, ifc)
	if err != nil {
		return err
	}
	ips := make([]string, len(neighbors))
	for i, n := range neighbors {
		ips[i] = n.IP
	}
	// Reverse DNS runs alongside the port scan.
	var names map[string]string
	namesDone := make(chan struct{})
	go func() {
		defer close(namesDone)
		names = LookupHostnames(ctx, ips)
	}()
	open := ScanPorts(ctx, ips, set.Ports)
	<-namesDone
	if err := ctx.Err(); err != nil {
		return err // incomplete: do not record
	}

	hosts := make([]store.Host, len(neighbors))
	for i, n := range neighbors {
		hosts[i] = store.Host{MAC: n.MAC, IP: n.IP, Hostname: names[n.IP], OpenPorts: open[n.IP]}
	}
	s.store.Update(set.Interface, time.Now(), hosts)
	return nil
}
