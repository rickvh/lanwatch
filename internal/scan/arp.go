// Package scan discovers devices (ARP), probes their ports and schedules scans.
package scan

import (
	"encoding/binary"
	"fmt"
	"net"
)

// Neighbor is a device that answered on the LAN.
type Neighbor struct {
	MAC string
	IP  string
}

// MaxSubnetBits is the shortest prefix (largest subnet) that will be swept.
const MaxSubnetBits = 16

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// buildARPRequest builds an Ethernet frame carrying an ARP "who-has dst" request.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	f := make([]byte, 42)
	copy(f[0:6], broadcastMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0806) // ethertype ARP
	binary.BigEndian.PutUint16(f[14:16], 1)      // hardware: ethernet
	binary.BigEndian.PutUint16(f[16:18], 0x0800) // protocol: IPv4
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], 1) // op: request
	copy(f[22:28], srcMAC)
	copy(f[28:32], srcIP.To4())
	// target hardware address (32:38) left zero
	copy(f[38:42], dstIP.To4())
	return f
}

// parseARP extracts the sender of an ARP frame.
func parseARP(f []byte) (senderMAC net.HardwareAddr, senderIP net.IP, ok bool) {
	if len(f) < 42 ||
		binary.BigEndian.Uint16(f[12:14]) != 0x0806 ||
		binary.BigEndian.Uint16(f[14:16]) != 1 ||
		binary.BigEndian.Uint16(f[16:18]) != 0x0800 ||
		f[18] != 6 || f[19] != 4 {
		return nil, nil, false
	}
	op := binary.BigEndian.Uint16(f[20:22])
	if op != 1 && op != 2 {
		return nil, nil, false
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, f[22:28])
	ip := make(net.IP, 4)
	copy(ip, f[28:32])
	return mac, ip, true
}

// subnetHosts lists the usable host addresses of n. It refuses subnets larger
// than a /MaxSubnetBits.
func subnetHosts(n *net.IPNet) ([]net.IP, error) {
	ones, bits := n.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only IPv4 subnets are supported")
	}
	if ones < MaxSubnetBits {
		return nil, fmt.Errorf("subnet %s is too large to sweep (maximum is /%d)", n, MaxSubnetBits)
	}
	if ones >= 31 {
		return nil, fmt.Errorf("subnet %s has no scannable hosts", n)
	}
	base := binary.BigEndian.Uint32(n.IP.To4())
	size := uint32(1) << (32 - ones)
	out := make([]net.IP, 0, size-2)
	for i := uint32(1); i < size-1; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+i)
		out = append(out, ip)
	}
	return out, nil
}
