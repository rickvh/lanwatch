package scan

import (
	"context"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// ping sends one echo request to every host and returns those that answered.
// It needs a raw socket (CAP_NET_RAW) and returns an error without it.
func (p prober) ping(ctx context.Context, hosts []string) ([]string, error) {
	lc := net.ListenConfig{}
	src := "0.0.0.0"
	if p.ifc != nil {
		lc.Control = bindToDevice(p.ifc.Name)
		src = p.ifc.IP.String()
	}
	pc, err := lc.ListenPacket(ctx, "ip4:icmp", src)
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	id := os.Getpid() & 0xffff
	for seq, h := range hosts {
		ip := net.ParseIP(h)
		if ip == nil || ip.To4() == nil {
			continue
		}
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: id, Seq: seq & 0xffff, Data: []byte("lanwatch")}}
		b, err := msg.Marshal(nil)
		if err != nil {
			continue
		}
		pc.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := pc.WriteTo(b, &net.IPAddr{IP: ip}); err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		time.Sleep(200 * time.Microsecond) // do not flood small devices
	}

	var alive []string
	seen := map[string]bool{}
	deadline := time.Now().Add(pingReplyTimeout)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		pc.SetReadDeadline(deadline)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && e.ID == id {
			if a := from.String(); !seen[a] {
				seen[a] = true
				alive = append(alive, a)
			}
		}
	}
	return alive, nil
}
