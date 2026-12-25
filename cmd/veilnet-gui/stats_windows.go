//go:build windows

package main

import (
	"net"

	"golang.org/x/sys/windows"
)

// readInterfaceStats đọc bộ đếm byte của adapter do Windows giữ. InOctets là dữ
// liệu máy nhận qua adapter (tải xuống), OutOctets là dữ liệu máy gửi (tải lên).
func readInterfaceStats(iface string) (rx, tx uint64, ok bool) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, 0, false
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(ifi.Index)} // #nosec G115 -- chỉ số giao diện Windows là uint32.
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return 0, 0, false
	}
	return row.InOctets, row.OutOctets, true
}
