//go:build !linux && !windows

package tun

import (
	"errors"
	"fmt"
	"net/netip"
)

// Open creates a TUN on Linux or Windows. Other platforms return errors.ErrUnsupported.
func Open(_ string, _ int) (Device, error) {
	return nil, fmt.Errorf("open TUN: %w", errors.ErrUnsupported)
}

// OpenIPv4 creates and configures a TUN, or returns errors.ErrUnsupported.
func OpenIPv4(name string, mtu int, _ netip.Prefix) (Device, error) {
	return Open(name, mtu)
}
