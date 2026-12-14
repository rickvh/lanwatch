//go:build !linux

package scan

import (
	"context"
	"fmt"

	"lanwatch/internal/netinfo"
)

// ARPSweep is only implemented on Linux.
func ARPSweep(ctx context.Context, ifc netinfo.Iface) ([]Neighbor, error) {
	return nil, fmt.Errorf("ARP scanning is only supported on Linux")
}
