//go:build ignore

// gen downloads the IEEE registries (MA-L, MA-M, MA-S) and writes oui.tsv.gz:
// one "PREFIX<TAB>Organization" line per assignment, prefix in upper-case hex
// (6, 7 or 9 digits). Run with: go generate ./internal/oui
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

var sources = []string{
	"https://standards-oui.ieee.org/oui/oui.csv",     // MA-L, 24 bit
	"https://standards-oui.ieee.org/oui28/mam.csv",   // MA-M, 28 bit
	"https://standards-oui.ieee.org/oui36/oui36.csv", // MA-S, 36 bit
}

func main() {
	client := &http.Client{Timeout: 2 * time.Minute}
	entries := map[string]string{}
	for _, url := range sources {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "lanwatch-oui-gen/1.0 (+https://standards.ieee.org/products-programs/regauth/)")
		resp, err := client.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		if resp.StatusCode != 200 {
			log.Fatalf("%s: %s", url, resp.Status)
		}
		r := csv.NewReader(resp.Body)
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		resp.Body.Close()
		if err != nil {
			log.Fatalf("%s: %v", url, err)
		}
		for _, row := range rows[1:] { // Registry,Assignment,Organization Name,...
			if len(row) < 3 {
				continue
			}
			prefix := strings.ToUpper(strings.TrimSpace(row[1]))
			name := strings.Join(strings.Fields(row[2]), " ")
			if prefix != "" && name != "" {
				entries[prefix] = name
			}
		}
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	f, err := os.Create("oui.tsv.gz")
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, entries[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d entries", len(keys))
}
