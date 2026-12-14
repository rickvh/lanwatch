package scan

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	hostnameWorkers = 32
	hostnameTimeout = 1500 * time.Millisecond
)

// lookupMDNS is replaceable in tests.
var lookupMDNS = mdnsLookup

// lookupAddr is replaceable in tests.
var lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

// LookupHostnames resolves the hostnames of ips with reverse DNS (PTR) queries
// and, in parallel, a unicast mDNS query to the device itself. A DNS result is
// preferred over an mDNS one. IPs without a result are omitted from the map.
func LookupHostnames(ctx context.Context, ips []string) map[string]string {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		out  = map[string]string{}
		jobs = make(chan string)
	)
	for i := 0; i < hostnameWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if name := resolveOne(ctx, ip); name != "" {
					mu.Lock()
					out[ip] = name
					mu.Unlock()
				}
			}
		}()
	}
	for _, ip := range ips {
		select {
		case jobs <- ip:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func resolveOne(ctx context.Context, ip string) string {
	c, cancel := context.WithTimeout(ctx, hostnameTimeout)
	defer cancel()

	mdns := make(chan string, 1)
	lookup := lookupMDNS
	go func() {
		name, _ := lookup(c, ip)
		mdns <- strings.TrimSuffix(name, ".")
	}()

	if names, err := lookupAddr(c, ip); err == nil && len(names) > 0 {
		if name := strings.TrimSuffix(names[0], "."); name != "" {
			return name
		}
	}
	return <-mdns
}
