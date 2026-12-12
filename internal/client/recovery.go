package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"
)

var errSourceLost = errors.New("địa chỉ nguồn UDP đã rời khỏi máy")

type sessionLost struct{ cause error }

func (e sessionLost) Error() string { return e.cause.Error() }
func (e sessionLost) Unwrap() error { return e.cause }

func recoverSession(ctx context.Context, delay time.Duration, connect func() error) error {
	recovering := false
	for ctx.Err() == nil {
		err := connect()
		var lost sessionLost
		var network *net.OpError
		if errors.As(err, &lost) {
			recovering = true
		} else if !recovering || (!errors.As(err, &network) && !errors.Is(err, os.ErrDeadlineExceeded)) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

// Socket đã kết nối vẫn giữ địa chỉ nguồn cũ sau khi giao diện mất địa chỉ đó.
func sourceAvailable(local net.Addr) bool {
	udp, ok := local.(*net.UDPAddr)
	if !ok {
		return true
	}
	ip := udp.AddrPort().Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, address := range addrs {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}
