//go:build linux

package server

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
	"golang.org/x/sys/unix"
)

// TestPlainKernelPing dùng TUN thật: client giả gửi ICMP echo request từ
// 10.8.0.2 tới 10.8.0.1 qua UDP, kernel trả echo reply qua TUN, server gói
// lại gửi về client. Chạy trong network namespace riêng:
//
//	sudo unshare --net -- env PATH="$PATH" VEILNET_TUN_TEST_NETNS=1 \
//	  go test -race -run TestPlainKernelPing -v ./internal/server
func TestPlainKernelPing(t *testing.T) {
	if os.Getenv("VEILNET_TUN_TEST_NETNS") != "1" {
		t.Skip("đặt VEILNET_TUN_TEST_NETNS=1 và chạy trong netns riêng")
	}
	if err := loopbackUp(); err != nil {
		t.Skipf("không bật được lo (thiếu quyền?): %v", err)
	}
	dev, err := tun.OpenIPv4("vntest0", 1400, netip.MustParsePrefix("10.8.0.1/24"))
	if err != nil {
		t.Skipf("không mở được TUN (thiếu quyền?): %v", err)
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewPlain(conn, dev, clientIP, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	for seq := uint16(1); seq <= 3; seq++ {
		req := icmpEcho(clientIP, serverIP, 8, seq)
		if _, err := client.WriteTo(plainData(uint64(seq), req), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("seq %d: không nhận được echo reply: %v", seq, err)
		}
		m, err := protocol.Decode(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		ct := m.(*protocol.Data).Ciphertext
		pkt := ct[:len(ct)-protocol.TagLen]
		src, dst, err := ipv4Addrs(pkt)
		if err != nil || src != serverIP || dst != clientIP {
			t.Fatalf("seq %d: reply %v -> %v (%v)", seq, src, dst, err)
		}
		ihl := int(pkt[0]&0x0f) * 4
		if pkt[9] != 1 || pkt[ihl] != 0 || binary.BigEndian.Uint16(pkt[ihl+6:]) != seq {
			t.Fatalf("seq %d: không phải ICMP echo reply đúng seq", seq)
		}
	}
}

// icmpEcho dựng gói IPv4 + ICMP echo (typ 8 = request) có checksum đúng.
func icmpEcho(src, dst netip.Addr, typ uint8, seq uint16) []byte {
	payload := []byte("veilnet-plain")
	icmp := make([]byte, 8+len(payload))
	icmp[0] = typ
	binary.BigEndian.PutUint16(icmp[4:], 0x5654)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))

	p := make([]byte, 20+len(icmp))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p))) // #nosec G115 -- gói nhỏ cố định.
	p[8] = 64
	p[9] = 1
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	copy(p[20:], icmp)
	return p
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) // #nosec G115 -- sum đã gập về 16 bit.
}

// loopbackUp bật interface lo của namespace hiện tại.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	req, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
		return err
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req)
}
