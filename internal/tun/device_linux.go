package tun

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	wireguard "golang.zx2c4.com/wireguard/tun"
)

const (
	tunPath = "/dev/net/tun"
	minMTU  = 68
	maxMTU  = 65535
)

type linuxDevice struct {
	native wireguard.Device
	name   string
	mtu    int

	readMu sync.Mutex
	bufs   [1][]byte
	sizes  [1]int
}

var _ Device = (*linuxDevice)(nil)

// Open creates a Linux TUN with the provided name and MTU. The link stays
// down until configured. Closing the device removes the link.
func Open(name string, mtu int) (Device, error) {
	if name == "" || len(name) >= unix.IFNAMSIZ || name == "." || name == ".." ||
		strings.ContainsAny(name, "\x00/%: \t\r\n") {
		return nil, fmt.Errorf("invalid TUN name %q", name)
	}
	if mtu < minMTU || mtu > maxMTU {
		return nil, fmt.Errorf("TUN MTU %d outside %d..%d", mtu, minMTU, maxMTU)
	}

	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, fmt.Errorf("create TUN request: %w", err)
	}
	// Exclusive creation protects an existing link. Leave off the virtio
	// header and offloads so the descriptor always carries individual IP packets.
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	fd, err := unix.Open(tunPath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunPath, err)
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, errors.Join(fmt.Errorf("create TUN %q: %w", name, err), unix.Close(fd))
	}

	// Apply the requested MTU before handing ownership to WireGuard. Its
	// constructor starts listeners before performing its own MTU check.
	if err := withIPv4Socket(name, func(socket int, req *unix.Ifreq) error {
		req.SetUint32(uint32(mtu)) // #nosec G115 -- mtu is bounded above.
		return unix.IoctlIfreq(socket, unix.SIOCSIFMTU, req)
	}); err != nil {
		return nil, errors.Join(fmt.Errorf("set TUN MTU: %w", err), unix.Close(fd))
	}

	file := os.NewFile(uintptr(fd), tunPath)
	native, err := wireguard.CreateTUNFromFile(file, mtu)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("initialize TUN %q: %w", name, err), file.Close())
	}
	return &linuxDevice{
		native: native,
		name:   name,
		mtu:    mtu,
		bufs:   [1][]byte{make([]byte, maxMTU+1)},
	}, nil
}

// OpenIPv4 creates a Linux TUN, assigns the host address and prefix, and
// brings the link up. If configuration fails, the new link is removed.
func OpenIPv4(name string, mtu int, address netip.Prefix) (Device, error) {
	if !address.IsValid() || !address.Addr().Is4() {
		return nil, fmt.Errorf("invalid TUN IPv4 prefix %s", address)
	}
	dev, err := Open(name, mtu)
	if err != nil {
		return nil, err
	}
	if err := setIPv4Up(dev.Name(), address); err != nil {
		return nil, errors.Join(fmt.Errorf("configure TUN %q: %w", name, err), dev.Close())
	}
	return dev, nil
}

func setIPv4Up(name string, address netip.Prefix) error {
	ip := address.Addr().As4()
	return withIPv4Socket(name, func(fd int, req *unix.Ifreq) error {
		for _, op := range []struct {
			value []byte
			cmd   uint
			label string
		}{
			{ip[:], unix.SIOCSIFADDR, "set IPv4 address"},
			{net.CIDRMask(address.Bits(), 32), unix.SIOCSIFNETMASK, "set IPv4 netmask"},
		} {
			if err := req.SetInet4Addr(op.value); err != nil {
				return fmt.Errorf("%s: %w", op.label, err)
			}
			if err := unix.IoctlIfreq(fd, op.cmd, req); err != nil {
				return fmt.Errorf("%s: %w", op.label, err)
			}
		}
		if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
			return fmt.Errorf("read link flags: %w", err)
		}
		req.SetUint16(req.Uint16() | unix.IFF_UP)
		if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req); err != nil {
			return fmt.Errorf("bring link up: %w", err)
		}
		return nil
	})
}

func withIPv4Socket(name string, apply func(fd int, req *unix.Ifreq) error) error {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("create interface request: %w", err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open interface control socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	return apply(fd, req)
}

func (d *linuxDevice) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, io.ErrShortBuffer
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()

	packets, err := d.native.Read(d.bufs[:], d.sizes[:], 0)
	if err != nil {
		return 0, fmt.Errorf("read TUN %q: %w", d.name, err)
	}
	if packets != 1 || d.sizes[0] == 0 {
		return 0, fmt.Errorf("read TUN %q: expected one non-empty packet", d.name)
	}
	if d.sizes[0] > len(buf) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, d.bufs[0][:d.sizes[0]]), nil
}

func (d *linuxDevice) Write(pkt []byte) (int, error) {
	if len(pkt) == 0 || len(pkt) > d.mtu {
		return 0, fmt.Errorf("write TUN %q: packet length %d outside 1..%d", d.name, len(pkt), d.mtu)
	}
	// No virtio header is enabled, so the descriptor writes one IP packet
	// directly and reports its byte count.
	n, err := d.native.File().Write(pkt)
	if err != nil {
		return n, fmt.Errorf("write TUN %q: %w", d.name, err)
	}
	return n, nil
}

func (d *linuxDevice) Name() string { return d.name }
func (d *linuxDevice) MTU() int     { return d.mtu }
func (d *linuxDevice) Close() error { return d.native.Close() }
