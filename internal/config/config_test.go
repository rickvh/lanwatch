package config

import (
	"io"
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts([]string{"80, 22", "8000-8002,22", " 443 "})
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParsePortsErrors(t *testing.T) {
	for _, in := range []string{"0", "65536", "abc", "10-5", "1-", "-5", ""} {
		if _, err := ParsePorts([]string{in}); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}

func TestFormatPorts(t *testing.T) {
	cases := map[string][]int{
		"22,80-82,443": {22, 80, 81, 82, 443},
		"1,2":          {1, 2},
		"":             nil,
	}
	for want, in := range cases {
		if got := FormatPorts(in); got != want {
			t.Errorf("FormatPorts(%v) = %q want %q", in, got, want)
		}
	}
}

func TestParseFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"-i", "30", "-p", "22", "--ports", "80,8000-8001", "-I", "eth1",
		"--describe-interface", "eth1=VLAN 10", "--describe-device", "AA:BB:CC:DD:EE:FF=Printer",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interval != 30 || cfg.Interface != "eth1" {
		t.Fatalf("bad cfg %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Ports, []int{22, 80, 8000, 8001}) {
		t.Fatalf("ports %v", cfg.Ports)
	}
	if cfg.IfaceDescriptions["eth1"] != "VLAN 10" {
		t.Fatalf("iface desc %v", cfg.IfaceDescriptions)
	}
	if cfg.DeviceDescriptions["aa:bb:cc:dd:ee:ff"] != "Printer" {
		t.Fatalf("dev desc %v", cfg.DeviceDescriptions)
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interval != DefaultInterval || len(cfg.Ports) == 0 || cfg.Listen != ":8080" {
		t.Fatalf("bad defaults %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	bad := [][]string{
		{"-i", "1"},
		{"-p", "99999"},
		{"--describe-device", "nonsense=x"},
		{"--describe-interface", "novalue"},
		{"extra"},
	}
	for _, args := range bad {
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("expected error for %v", args)
		}
	}
}
