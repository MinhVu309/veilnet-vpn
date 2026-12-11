package server

import (
	"errors"
	"net"
	"net/netip"
	"os"
)

// maxUDPPacket đủ chứa mọi datagram UDP.
const maxUDPPacket = 65535

// Lỗi định tuyến gói.
var (
	ErrNotIPv4      = errors.New("server: không phải gói IPv4")
	ErrSpoofedSrc   = errors.New("server: IP nguồn không khớp client")
	ErrNoEndpoint   = errors.New("server: chưa biết endpoint của client")
	errInvalidSetup = errors.New("server: tham số không hợp lệ")
)

// ipv4Addrs đọc IP nguồn và đích của gói IPv4 (không log nội dung gói).
func ipv4Addrs(pkt []byte) (src, dst netip.Addr, err error) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return src, dst, ErrNotIPv4
	}
	return netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), nil
}

func isClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}
