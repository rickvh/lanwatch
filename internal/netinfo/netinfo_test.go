package netinfo

import (
	"reflect"
	"strings"
	"testing"
)

const routeFile = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0102A8C0	0003	0	0	100	00000000	0	0	0
eth1	00000000	010AA8C0	0003	0	0	50	00000000	0	0	0
eth0	0002A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`

func TestRoutes(t *testing.T) {
	routes, err := ParseRoutes(strings.NewReader(routeFile))
	if err != nil || len(routes) != 3 {
		t.Fatalf("routes=%v err=%v", routes, err)
	}
	if r, ok := bestDefault(routes); !ok || r.Iface != "eth1" {
		t.Fatalf("best default %+v", r)
	}
	if gw := GatewayFor(routes, "eth0"); gw != "192.168.2.1" {
		t.Fatalf("gw eth0 = %q", gw)
	}
	if gw := GatewayFor(routes, "eth1"); gw != "192.168.10.1" {
		t.Fatalf("gw eth1 = %q", gw)
	}
	if gw := GatewayFor(routes, "eth9"); gw != "" {
		t.Fatalf("gw eth9 = %q", gw)
	}
}

func TestResolvConf(t *testing.T) {
	got := ParseResolvConf(strings.NewReader("# c\nsearch lan\nnameserver 1.1.1.1\nnameserver 192.168.1.1\n"))
	if !reflect.DeepEqual(got, []string{"1.1.1.1", "192.168.1.1"}) {
		t.Fatal(got)
	}
}

func TestKeyValueLease(t *testing.T) {
	if v := ParseKeyValue(strings.NewReader("ADDRESS=1.2.3.4\nSERVER_ADDRESS=192.168.1.1\n"), "SERVER_ADDRESS"); v != "192.168.1.1" {
		t.Fatal(v)
	}
}

func TestDhclientLeases(t *testing.T) {
	data := `lease {
  interface "eth0";
  option dhcp-server-identifier 10.0.0.1;
}
lease {
  interface "eth1";
  option dhcp-server-identifier 10.1.0.1;
}
lease {
  interface "eth0";
  option dhcp-server-identifier 10.0.0.254;
}
`
	if v := ParseDhclientLeases(strings.NewReader(data), "eth0"); v != "10.0.0.254" {
		t.Fatal(v)
	}
	if v := ParseDhclientLeases(strings.NewReader(data), "eth1"); v != "10.1.0.1" {
		t.Fatal(v)
	}
	if v := ParseDhclientLeases(strings.NewReader(data), "eth2"); v != "" {
		t.Fatal(v)
	}
}
