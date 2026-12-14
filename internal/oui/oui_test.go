package oui

import (
	"strings"
	"testing"
)

func TestVendor(t *testing.T) {
	if v := Vendor("00:00:0c:12:34:56"); !strings.Contains(v, "Cisco") {
		t.Errorf("00:00:0c => %q", v)
	}
	// separators and case do not matter
	if Vendor("00-00-0C-12-34-56") != Vendor("00000c123456") {
		t.Error("formats should be equivalent")
	}
	// locally administered bit => randomized/private
	if v := Vendor("da:a1:19:12:34:56"); v != PrivateMAC {
		t.Errorf("locally administered => %q", v)
	}
	// unknown or malformed input
	for _, in := range []string{"", "zz:zz:zz:zz:zz:zz", "00:00"} {
		if v := Vendor(in); v != "" {
			t.Errorf("Vendor(%q) = %q, want empty", in, v)
		}
	}
}

func TestTableLoaded(t *testing.T) {
	Vendor("00:00:0c:00:00:00")
	if len(table) < 30000 {
		t.Fatalf("registry looks truncated: %d entries", len(table))
	}
}
