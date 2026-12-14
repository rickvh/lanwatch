//go:build !linux

package scan

import "syscall"

// bindToDevice is a no-op where SO_BINDTODEVICE is unavailable; the source
// address binding still selects the interface in most setups.
func bindToDevice(name string) func(network, address string, c syscall.RawConn) error {
	return nil
}
