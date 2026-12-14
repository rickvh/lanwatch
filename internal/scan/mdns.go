package scan

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const mdnsTimeout = 1 * time.Second

// mdnsPort is the destination port of the unicast query; replaceable in tests.
var mdnsPort = 5353

// mdnsLookup asks a device directly (unicast "legacy" mDNS query from an
// ephemeral port) for its name by sending a PTR query for its address.
// Devices with an mDNS responder (Apple, Linux/avahi, printers, ...) answer
// with names like "my-phone.local".
func mdnsLookup(ctx context.Context, ip string) (string, error) {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return "", fmt.Errorf("not an IPv4 address: %q", ip)
	}
	var id [2]byte
	rand.Read(id[:])
	query := buildPTRQuery(binary.BigEndian.Uint16(id[:]), reverseName(parsed))

	d := net.Dialer{Timeout: mdnsTimeout}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, fmt.Sprint(mdnsPort)))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(mdnsTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf) // a closed port yields "connection refused" quickly
		if err != nil {
			return "", err
		}
		if name, err := parsePTRResponse(buf[:n], binary.BigEndian.Uint16(id[:])); err == nil {
			return name, nil
		}
	}
}

func reverseName(ip net.IP) string {
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip[3], ip[2], ip[1], ip[0])
}

// buildPTRQuery encodes a DNS query for a PTR record.
func buildPTRQuery(id uint16, name string) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[4:6], 1) // one question
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 12, 0, 1) // root, QTYPE PTR, QCLASS IN
	return b
}

var errBadDNS = errors.New("malformed DNS message")

// parsePTRResponse returns the first PTR target of a DNS response with the given id.
func parsePTRResponse(msg []byte, id uint16) (string, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[0:2]) != id || msg[2]&0x80 == 0 {
		return "", errBadDNS
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var err error
	for i := 0; i < qd; i++ { // legacy unicast responses echo the question
		if _, off, err = readName(msg, off); err != nil {
			return "", err
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if _, off, err = readName(msg, off); err != nil {
			return "", err
		}
		if off+10 > len(msg) {
			return "", errBadDNS
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return "", errBadDNS
		}
		if typ == 12 {
			name, _, err := readName(msg, off)
			if err != nil {
				return "", err
			}
			return name, nil
		}
		off += rdlen
	}
	return "", errBadDNS
}

// readName decodes a possibly compressed domain name at off and returns the
// name and the offset just after it (in the uncompressed stream).
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next, jumped := 0, false
	for hops := 0; hops < 32; hops++ {
		if off >= len(msg) {
			return "", 0, errBadDNS
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0: // compression pointer
			if off+1 >= len(msg) {
				return "", 0, errBadDNS
			}
			if !jumped {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			jumped = true
		case l&0xC0 != 0:
			return "", 0, errBadDNS
		default:
			if off+1+l > len(msg) {
				return "", 0, errBadDNS
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errBadDNS
}
