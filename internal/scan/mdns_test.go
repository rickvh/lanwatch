package scan

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
)

// fakeResponse builds a response to query with one PTR answer, using a
// compression pointer for the answer name like real responders do.
func fakeResponse(query []byte, target string) []byte {
	r := append([]byte(nil), query...)
	r[2], r[3] = 0x84, 0 // response, authoritative
	binary.BigEndian.PutUint16(r[6:8], 1)
	r = append(r, 0xC0, 12) // name: pointer to the question name
	r = append(r, 0, 12, 0, 1, 0, 0, 0, 10)
	var rdata []byte
	rdata = append(rdata, 5)
	rdata = append(rdata, "phone"...)
	rdata = append(rdata, 5)
	rdata = append(rdata, "local"...)
	rdata = append(rdata, 0)
	r = append(r, byte(len(rdata)>>8), byte(len(rdata)))
	return append(r, rdata...)
}

func TestPTRQueryResponse(t *testing.T) {
	q := buildPTRQuery(0x1234, "7.0.0.10.in-addr.arpa")
	if got, err := parsePTRResponse(fakeResponse(q, ""), 0x1234); err != nil || got != "phone.local" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := parsePTRResponse(fakeResponse(q, ""), 0x9999); err == nil {
		t.Fatal("wrong id must be rejected")
	}
	if _, err := parsePTRResponse(q, 0x1234); err == nil {
		t.Fatal("a query is not a response")
	}
	if _, err := parsePTRResponse([]byte{1, 2, 3}, 1); err == nil {
		t.Fatal("short message must be rejected")
	}
	// compression pointer loop must not hang
	loop := append(append([]byte(nil), q[:12]...), 0xC0, 12)
	if _, _, err := readName(loop, 12); err == nil {
		t.Fatal("pointer loop must be rejected")
	}
}

func TestMDNSLookupOverUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil {
			pc.WriteTo(fakeResponse(buf[:n], ""), addr)
		}
	}()

	old := mdnsPort
	mdnsPort = pc.LocalAddr().(*net.UDPAddr).Port
	defer func() { mdnsPort = old }()

	name, err := mdnsLookup(context.Background(), "127.0.0.1")
	if err != nil || name != "phone.local" {
		t.Fatalf("got %q err %v", name, err)
	}

	// nothing listening: must fail quickly rather than hang
	pc.Close()
	if _, err := mdnsLookup(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("expected error when nobody answers")
	}
}
