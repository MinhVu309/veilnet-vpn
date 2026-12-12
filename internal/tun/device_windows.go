package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/MinhVu309/veilnet-vpn/internal/tun/winnet"
	wireguard "golang.zx2c4.com/wireguard/tun"
)

type windowsDevice struct {
	native  wireguard.Device
	name    string
	mtu     int
	readMu  sync.Mutex
	writeMu sync.Mutex
	packet  [65535]byte
}

// Open tạo adapter Wintun riêng. Windows xóa adapter khi đóng handle.
func Open(name string, mtu int) (Device, error) {
	if name == "" || strings.ContainsAny(name, "\x00=\r\n") || mtu < 576 || mtu > 65535 {
		return nil, errors.New("tên Wintun hoặc MTU không hợp lệ")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range interfaces {
		if strings.EqualFold(iface.Name, name) {
			return nil, fmt.Errorf("giao diện %q đã tồn tại", name)
		}
	}
	native, err := wireguard.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("tạo Wintun (kiểm tra wintun.dll và quyền Administrator): %w", err)
	}
	return &windowsDevice{native: native, name: name, mtu: mtu}, nil
}

// OpenIPv4 gán IP và MTU do server cấp cho adapter mới tạo.
func OpenIPv4(name string, mtu int, address netip.Prefix) (Device, error) {
	if !address.IsValid() || !address.Addr().Is4() {
		return nil, fmt.Errorf("prefix IPv4 không hợp lệ: %s", address)
	}
	dev, err := Open(name, mtu)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, errors.Join(err, dev.Close())
	}
	index := strconv.Itoa(iface.Index)
	ctx := context.Background()
	if err := winnet.IPv4(ctx, "set", "subinterface", "interface="+index, "mtu="+strconv.Itoa(mtu), "store=active"); err != nil {
		return nil, errors.Join(err, dev.Close())
	}
	if err := winnet.IPv4(ctx, "set", "address", "name="+index, "source=static", "address="+address.String(), "gateway=none", "store=active"); err != nil {
		return nil, errors.Join(err, dev.Close())
	}
	return dev, nil
}

func (d *windowsDevice) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, io.ErrShortBuffer
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	// Wintun sao chép theo kích thước bộ đệm. Đọc trọn gói trước khi kiểm tra độ dài.
	var sizes [1]int
	n, err := d.native.Read([][]byte{d.packet[:]}, sizes[:], 0)
	if err != nil {
		return 0, err
	}
	if n != 1 || sizes[0] <= 0 {
		return 0, errors.New("thiết bị Wintun trả về gói rỗng")
	}
	if sizes[0] > len(buf) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, d.packet[:sizes[0]]), nil
}

func (d *windowsDevice) Write(packet []byte) (int, error) {
	if len(packet) == 0 || len(packet) > d.mtu {
		return 0, fmt.Errorf("độ dài gói Wintun không hợp lệ: %d", len(packet))
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	n, err := d.native.Write([][]byte{packet}, 0)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, io.ErrShortWrite
	}
	return len(packet), nil
}
func (d *windowsDevice) Name() string { return d.name }
func (d *windowsDevice) MTU() int     { return d.mtu }
func (d *windowsDevice) Close() error { return d.native.Close() }
