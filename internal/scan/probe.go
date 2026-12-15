package scan

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"lanwatch/internal/netinfo"
	"lanwatch/internal/policy"
)

const (
	probeWorkers     = 512
	portDialTimeout  = 800 * time.Millisecond
	udpReplyTimeout  = 800 * time.Millisecond
	pingReplyTimeout = 1500 * time.Millisecond
)

// prober sends probes, from a given interface when ifc is set.
type prober struct {
	ifc *netinfo.Iface
}

func (p prober) dialer(network string) *net.Dialer {
	d := &net.Dialer{Timeout: portDialTimeout}
	if p.ifc != nil {
		d.Control = bindToDevice(p.ifc.Name)
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: p.ifc.IP}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: p.ifc.IP}
		}
	}
	return d
}

// probeTCP connects to host:port. A refused connection is "closed"; no answer
// (timeout) or an ICMP error from a firewall is "filtered".
func (p prober) probeTCP(ctx context.Context, host string, port int) string {
	c, err := p.dialer("tcp").DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		c.Close()
		return policy.Open
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return policy.Closed
	}
	return policy.Filtered
}

// udpPayloads holds requests that make common services answer; other ports get
// a single zero byte, which at least provokes an ICMP port unreachable.
var udpPayloads = map[int][]byte{
	// DNS: standard query for "." NS
	53: {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1},
	// NTP: client request
	123: append([]byte{0x1b}, make([]byte, 47)...),
	// SNMPv1 GetRequest sysDescr.0, community "public"
	161: {0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa0, 0x19, 0x02, 0x04, 0x71, 0x42, 0x01, 0x01,
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00},
}

// probeUDP sends a datagram. An answer is "open", an ICMP port unreachable is
// "closed"; silence is reported as "filtered" (it may also be an open port
// that ignores our request).
func (p prober) probeUDP(ctx context.Context, host string, port int) string {
	c, err := p.dialer("udp").DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return policy.Filtered
	}
	defer c.Close()
	payload := udpPayloads[port]
	if payload == nil {
		payload = []byte{0}
	}
	buf := make([]byte, 512)
	for try := 0; try < 2; try++ {
		c.SetDeadline(time.Now().Add(udpReplyTimeout))
		if _, err := c.Write(payload); err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				return policy.Closed
			}
			return policy.Filtered
		}
		n, err := c.Read(buf)
		switch {
		case err == nil && n >= 0:
			return policy.Open
		case errors.Is(err, syscall.ECONNREFUSED):
			return policy.Closed
		case ctx.Err() != nil:
			return policy.Filtered
		}
	}
	return policy.Filtered
}

// HostResult is what probing one host found.
type HostResult struct {
	Results []policy.Result
}

// Alive reports whether the host answered anything.
func (h HostResult) Alive() bool { return len(h.Results) > 0 }

// OpenTCP returns the open TCP ports, sorted.
func (h HostResult) OpenTCP() []int {
	var out []int
	for _, r := range h.Results {
		if r.Proto == policy.TCP && r.State == policy.Open {
			out = append(out, r.Port)
		}
	}
	sort.Ints(out)
	return out
}

// probeAll probes every host: TCP and UDP ports plus, when icmp is set, an
// echo request. Hosts that answer nothing are absent from the result.
// icmpOK is false if ping could not be used (missing privileges).
func (p prober) probeAll(ctx context.Context, hosts []string, tcp, udp []int, icmp bool) (res map[string]*HostResult, icmpOK bool) {
	res = map[string]*HostResult{}
	var mu sync.Mutex
	add := func(host string, r policy.Result) {
		mu.Lock()
		defer mu.Unlock()
		h := res[host]
		if h == nil {
			h = &HostResult{}
			res[host] = h
		}
		h.Results = append(h.Results, r)
	}

	type job struct {
		host  string
		proto string
		port  int
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < probeWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				var st string
				if j.proto == policy.TCP {
					st = p.probeTCP(ctx, j.host, j.port)
				} else {
					st = p.probeUDP(ctx, j.host, j.port)
				}
				if st != policy.Filtered {
					add(j.host, policy.Result{Proto: j.proto, Port: j.port, State: st})
				}
			}
		}()
	}

	if icmp {
		wg.Add(1)
		go func() {
			defer wg.Done()
			alive, err := p.ping(ctx, hosts)
			if err != nil {
				return
			}
			icmpOK = true
			for _, h := range alive {
				add(h, policy.Result{Proto: policy.ICMP, State: policy.Open})
			}
		}()
	}

feed:
	for _, h := range hosts {
		for _, port := range tcp {
			select {
			case jobs <- job{h, policy.TCP, port}:
			case <-ctx.Done():
				break feed
			}
		}
		for _, port := range udp {
			select {
			case jobs <- job{h, policy.UDP, port}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	return res, icmpOK
}
