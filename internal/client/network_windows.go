package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"unsafe"

	"github.com/MinhVu309/veilnet-vpn/internal/tun/winnet"
	"golang.org/x/sys/windows"
)

type commandRunner func(context.Context, ...string) error

var systemCommand commandRunner = winnet.IPv4

type systemRoute struct {
	Device, Gateway string
	existing        bool
}

func endpointRoute(ctx context.Context, _ commandRunner, endpoint netip.Addr) (systemRoute, error) {
	if err := ctx.Err(); err != nil {
		return systemRoute{}, err
	}
	if !endpoint.Is4() {
		return systemRoute{}, errors.New("cần endpoint IPv4")
	}
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: endpoint.As4()}, &index); err != nil {
		return systemRoute{}, fmt.Errorf("tìm giao diện tới server: %w", err)
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return systemRoute{}, fmt.Errorf("đọc bảng định tuyến: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table)) // #nosec G103 -- giải phóng đúng bảng do Windows cấp.
	return selectRoute(table.Rows(), index, endpoint)
}

// Với AF_INET, 4 byte đầu của Data là địa chỉ IPv4 theo thứ tự mạng.
func routeIPv4(raw windows.RawSockaddrInet) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], raw.Data[0])
	return netip.AddrFrom4(b)
}

func selectRoute(rows []windows.MibIpForwardRow2, index uint32, endpoint netip.Addr) (systemRoute, error) {
	bestBits := -1
	var bestMetric uint32
	var via systemRoute
	for _, row := range rows {
		if row.InterfaceIndex != index {
			continue
		}
		bits := int(row.DestinationPrefix.PrefixLength)
		if bits < bestBits || (bits == bestBits && row.Metric >= bestMetric) {
			continue
		}
		if !netip.PrefixFrom(routeIPv4(row.DestinationPrefix.Prefix), bits).Contains(endpoint) {
			continue
		}
		bestBits, bestMetric = bits, row.Metric
		via = systemRoute{Device: strconv.FormatUint(uint64(index), 10), existing: bits == 32}
		if gateway := routeIPv4(row.NextHop); !gateway.IsUnspecified() {
			via.Gateway = gateway.String()
		}
	}
	if bestBits < 0 {
		return systemRoute{}, errors.New("không tìm được đường cũ tới server")
	}
	return via, nil
}

func (p networkPlan) apply(ctx context.Context, run commandRunner, device string) (func() error, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, err
	}
	return p.applyRoutes(ctx, run, strconv.Itoa(iface.Index))
}

func (p networkPlan) applyRoutes(ctx context.Context, run commandRunner, index string) (func() error, error) {
	// Không ngắt giữa chừng lệnh netsh đang thay đổi mạng. Mỗi lệnh có timeout riêng.
	stable := context.WithoutCancel(ctx)
	var undo [][]string
	cleanup := func() error {
		var result error
		for i := len(undo) - 1; i >= 0; i-- {
			result = errors.Join(result, run(stable, undo[i]...))
		}
		undo = nil
		return result
	}
	fail := func(err error) (func() error, error) { return nil, errors.Join(err, cleanup()) }
	for _, r := range p.routes {
		if r.via.existing {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		device := r.via.Device
		if device == "" {
			device = index
		}
		args := []string{"route", "prefix=" + r.prefix.String(), "interface=" + device}
		if r.via.Gateway != "" {
			args = append(args, "nexthop="+r.via.Gateway)
		}
		args = append(args, "store=active")
		if err := run(stable, append([]string{"add"}, args...)...); err != nil {
			return fail(err)
		}
		undo = append(undo, append([]string{"delete"}, args...))
	}
	if p.dns.IsValid() && !p.dns.IsUnspecified() {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		// Chỉ đặt DNS trên adapter mới của phiên này.
		undo = append(undo, []string{"set", "dnsservers", "name=" + index, "source=dhcp"})
		if err := run(stable, "set", "dnsservers", "name="+index, "source=static", "address="+p.dns.String(), "validate=no"); err != nil {
			return fail(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return cleanup, nil
}
