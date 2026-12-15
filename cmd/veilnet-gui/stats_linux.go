//go:build linux

package main

import (
	"os"
)

// readInterfaceStats đọc bộ đếm byte trong /proc/net/dev (theo netns của tiến trình GUI).
func readInterfaceStats(iface string) (rx, tx uint64, ok bool) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	return parseNetDev(string(data), iface)
}
