package scan

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	portWorkers     = 512
	portDialTimeout = 800 * time.Millisecond
)

// ScanPorts probes every port on every host with TCP connects and returns the
// open ports per host IP (sorted). Hosts without open ports map to nil.
func ScanPorts(ctx context.Context, hosts []string, ports []int) map[string][]int {
	type job struct {
		host string
		port int
	}
	jobs := make(chan job)
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = make(map[string][]int, len(hosts))
	)
	for _, h := range hosts {
		out[h] = nil
	}

	d := net.Dialer{Timeout: portDialTimeout}
	for i := 0; i < portWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(j.host, strconv.Itoa(j.port)))
				if err != nil {
					continue
				}
				c.Close()
				mu.Lock()
				out[j.host] = append(out[j.host], j.port)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, h := range hosts {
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
	return out
}
