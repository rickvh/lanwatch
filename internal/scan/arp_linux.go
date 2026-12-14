//go:build linux

package scan

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"lanwatch/internal/netinfo"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// ARPSweep sends an ARP request for every host of the interface's subnet and
// collects the replies. It needs CAP_NET_RAW.
func ARPSweep(ctx context.Context, ifc netinfo.Iface) ([]Neighbor, error) {
	targets, err := subnetHosts(ifc.Net)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ARP)))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("cannot open raw socket: permission denied (run as root or with CAP_NET_RAW)")
		}
		return nil, fmt.Errorf("cannot open raw socket: %w", err)
	}
	defer syscall.Close(fd)

	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ARP), Ifindex: ifc.Index}); err != nil {
		return nil, fmt.Errorf("bind to %s: %w", ifc.Name, err)
	}
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}

	var sendErr error
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		to := &syscall.SockaddrLinklayer{Ifindex: ifc.Index, Halen: 6, Protocol: htons(syscall.ETH_P_ARP)}
		copy(to.Addr[:], broadcastMAC)
		for i, ip := range targets {
			if ctx.Err() != nil {
				return
			}
			if err := syscall.Sendto(fd, buildARPRequest(ifc.MAC, ifc.IP, ip), 0, to); err != nil && sendErr == nil {
				sendErr = err
			}
			if i%128 == 127 {
				time.Sleep(10 * time.Millisecond) // pace large sweeps
			}
		}
	}()
	// Wait for the sender before the deferred Close above runs.
	defer func() { <-sendDone }()

	found := map[string]Neighbor{}
	var deadline time.Time
	buf := make([]byte, 2048)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if deadline.IsZero() {
			select {
			case <-sendDone:
				deadline = time.Now().Add(2 * time.Second) // grace period for late replies
			default:
			}
		} else if time.Now().After(deadline) {
			break
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, fmt.Errorf("receive: %w", err)
		}
		mac, ip, ok := parseARP(buf[:n])
		if !ok || ip.IsUnspecified() || ip.Equal(ifc.IP) || !ifc.Net.Contains(ip) || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		found[mac.String()] = Neighbor{MAC: mac.String(), IP: ip.String()}
	}

	if len(found) == 0 && sendErr != nil {
		return nil, fmt.Errorf("send ARP requests: %w", sendErr)
	}
	out := make([]Neighbor, 0, len(found))
	for _, n := range found {
		out = append(out, n)
	}
	return out, nil
}
