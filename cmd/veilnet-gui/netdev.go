package main

import (
	"strconv"
	"strings"
)

// parseNetDev lấy rx_bytes (cột 1) và tx_bytes (cột 9) của một interface trong /proc/net/dev.
func parseNetDev(data, iface string) (rx, tx uint64, ok bool) {
	for line := range strings.SplitSeq(data, "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(name) != iface {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			return 0, 0, false
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			return 0, 0, false
		}
		return r, t, true
	}
	return 0, 0, false
}
