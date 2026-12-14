// Package oui maps MAC addresses to the vendor that holds the IEEE assignment.
// The registry is embedded (see gen.go), so lookups are offline.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"
)

//go:generate go run gen.go

//go:embed oui.tsv.gz
var data []byte

// PrivateMAC is returned for locally administered (e.g. randomized) addresses.
const PrivateMAC = "Private (randomized) MAC"

var (
	once  sync.Once
	table map[string]string
)

func load() {
	table = map[string]string{}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if prefix, name, ok := strings.Cut(sc.Text(), "\t"); ok {
			table[prefix] = name
		}
	}
}

// normalize returns the upper-case hex digits of a MAC address.
func normalize(mac string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(mac) {
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'F':
			b.WriteRune(c)
		case c == ':' || c == '-' || c == '.':
		default:
			return ""
		}
	}
	return b.String()
}

// Vendor returns the vendor of a MAC address, PrivateMAC for locally
// administered addresses, or "" if unknown.
func Vendor(mac string) string {
	h := normalize(mac)
	if len(h) < 6 {
		return ""
	}
	once.Do(load)
	// Locally administered bit (0x02 of the first octet): not assigned by the IEEE.
	if first := hexVal(h[1]); first&0x2 != 0 {
		return PrivateMAC
	}
	for _, n := range []int{9, 7, 6} { // longest prefix wins: MA-S, MA-M, MA-L
		if len(h) >= n {
			if v, ok := table[h[:n]]; ok {
				return v
			}
		}
	}
	return ""
}

func hexVal(c byte) int {
	if c >= 'A' {
		return int(c-'A') + 10
	}
	return int(c - '0')
}
