package scan

import (
	"context"
	"errors"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"lanwatch/internal/netinfo"
)

const (
	portWorkers     = 512
	portDialTimeout = 800 * time.Millisecond
)

// ScanPorts probes every port on every host with TCP connects and returns the
// open ports per host IP (sorted). Hosts without open ports map to nil.
func ScanPorts(ctx context.Context, hosts []string, ports []int) map[string][]int {
	open, _ := scanPorts(ctx, &net.Dialer{Timeout: portDialTimeout}, hosts, ports)
	return open
}

// dialerFrom returns a dialer whose connections originate from ifc: bound to
// its IP address and, where supported, to the device itself.
func dialerFrom(ifc netinfo.Iface) *net.Dialer {
	return &net.Dialer{
		Timeout:   portDialTimeout,
		LocalAddr: &net.TCPAddr{IP: ifc.IP},
		Control:   bindToDevice(ifc.Name),
	}
}

// scanPorts is ScanPorts with a custom dialer. It also reports which hosts are
// alive: a host that accepts or actively refuses a connection is up.
func scanPorts(ctx context.Context, d *net.Dialer, hosts []string, ports []int) (map[string][]int, map[string]bool) {
	type job struct {
		host string
		port int
	}
	jobs := make(chan job)
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		out   = make(map[string][]int, len(hosts))
		alive = map[string]bool{}
	)
	for _, h := range hosts {
		out[h] = nil
	}
	for i := 0; i < portWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(j.host, strconv.Itoa(j.port)))
				if err != nil {
					if errors.Is(err, syscall.ECONNREFUSED) {
						mu.Lock()
						alive[j.host] = true
						mu.Unlock()
					}
					continue
				}
				c.Close()
				mu.Lock()
				alive[j.host] = true
				out[j.host] = append(out[j.host], j.port)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, h := range hosts {
		log.Printf("scanning %s", h)
		for _, p := range ports {
			select {
			case jobs <- job{h, p}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()

	for _, v := range out {
		sort.Ints(v)
	}
	return out, alive
}
