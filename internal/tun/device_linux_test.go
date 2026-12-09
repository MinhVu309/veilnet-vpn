package tun

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxTUNRejectsInvalidArguments(t *testing.T) {
	t.Run("name", func(t *testing.T) {
		for _, name := range []string{"", ".", "a/b", "tun%d", "bad name", "0123456789abcdef"} {
			if dev, err := Open(name, 1400); err == nil {
				_ = dev.Close()
				t.Errorf("Open(%q) accepted an invalid name", name)
			}
		}
	})
	t.Run("MTU", func(t *testing.T) {
		for _, mtu := range []int{0, 67, 65536} {
			if dev, err := Open("vh02tun", mtu); err == nil {
				_ = dev.Close()
				t.Errorf("Open accepted invalid MTU %d", mtu)
			}
		}
	})
	t.Run("prefix", func(t *testing.T) {
		for _, prefix := range []netip.Prefix{{}, netip.MustParsePrefix("2001:db8::1/64")} {
			if dev, err := OpenIPv4("vh02tun", 1400, prefix); err == nil {
				_ = dev.Close()
				t.Errorf("OpenIPv4 accepted invalid prefix %s", prefix)
			}
		}
	})
}

func TestLinuxTUNPacketRoundTrip(t *testing.T) {
	if os.Getenv("VEILNET_TUN_TEST_NETNS") != "1" {
		t.Skip("set VEILNET_TUN_TEST_NETNS=1 inside an isolated network namespace")
	}

	const (
		name = "vh02tun"
		mtu  = 1400
	)
	local := netip.MustParsePrefix("192.0.2.1/24")
	peer := netip.MustParseAddrPort("192.0.2.2:51202")
	dev, err := OpenIPv4(name, mtu, local)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENODEV) {
		t.Skipf("Linux TUN unavailable in test namespace: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Error(err)
		}
	})
	if dev.Name() != name || dev.MTU() != mtu {
		t.Fatalf("Device name/MTU = %q/%d, want %q/%d", dev.Name(), dev.MTU(), name, mtu)
	}
	assertLinuxLink(t, dev, local)
	if duplicate, err := Open(name, mtu); err == nil {
		_ = duplicate.Close()
		t.Fatal("Open attached to an existing TUN")
	}

	deviceFile := dev.(*linuxDevice).native.File()
	if err := deviceFile.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.Addr(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	if err := socket.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	for _, payload := range []string{"discard", "first", "second"} {
		if _, err := socket.WriteToUDPAddrPort([]byte(payload), peer); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := dev.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short Read = %d, %v; want 0, io.ErrShortBuffer", n, err)
	}
	packet := make([]byte, mtu)
	for _, payload := range []string{"first", "second"} {
		for {
			n, err := dev.Read(packet)
			if err != nil {
				t.Fatal(err)
			}
			// The kernel can send unrelated traffic, such as IPv6 neighbor discovery.
			if n < 28 || packet[0] != 0x45 || packet[9] != 17 ||
				netip.AddrFrom4([4]byte(packet[12:16])) != local.Addr() ||
				netip.AddrFrom4([4]byte(packet[16:20])) != peer.Addr() {
				continue
			}
			if string(packet[28:n]) == "discard" {
				continue
			}
			if n != 28+len(payload) || int(binary.BigEndian.Uint16(packet[2:4])) != n ||
				string(packet[28:n]) != payload {
				t.Fatalf("Read returned an unexpected IPv4 UDP packet for %q: %x", payload, packet[:n])
			}
			break
		}
	}
	assertTUNWrite(t, dev, socket, peer)

	if err := deviceFile.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		for {
			if _, err := dev.Read(packet); err != nil {
				readDone <- err
				return
			}
		}
	}()
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read after Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not release Read")
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("TUN interface still exists after Close")
	}
}

func assertLinuxLink(t *testing.T, dev Device, prefix netip.Prefix) {
	t.Helper()
	iface, err := net.InterfaceByName(dev.Name())
	if err != nil {
		t.Fatal(err)
	}
	if iface.MTU != dev.MTU() || iface.Flags&net.FlagUp == 0 {
		t.Fatalf("kernel MTU/flags = %d/%v", iface.MTU, iface.Flags)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addresses {
		if addr.String() == prefix.String() {
			return
		}
	}
	t.Fatalf("TUN addresses = %v, want %s", addresses, prefix)
}

func assertTUNWrite(t *testing.T, dev Device, socket *net.UDPConn, peer netip.AddrPort) {
	t.Helper()
	const payload = "reply"
	dst := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:4], uint16(28+len(payload)))
	srcIP, dstIP := peer.Addr().As4(), dst.Addr().As4()
	copy(packet[12:16], srcIP[:])
	copy(packet[16:20], dstIP[:])
	binary.BigEndian.PutUint16(packet[10:12], ipv4Checksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:22], peer.Port())
	binary.BigEndian.PutUint16(packet[22:24], dst.Port())
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)

	if n, err := dev.Write(packet); n != len(packet) || err != nil {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(packet))
	}
	buffer := make([]byte, 64)
	n, from, err := socket.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if from != peer || string(buffer[:n]) != payload {
		t.Fatalf("UDP received %q from %s", buffer[:n], from)
	}
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum & 0xffff)
}
