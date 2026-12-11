package client

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

const udpTestTimeout = 4 * time.Second

type observedUDP struct {
	*net.UDPConn
	sent    chan protocol.Type
	refused chan struct{}
}

func (c *observedUDP) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	c.observeError(err)
	return n, err
}

func (c *observedUDP) Write(b []byte) (int, error) {
	n, err := c.UDPConn.Write(b)
	c.observeError(err)
	if n > 0 {
		select {
		case c.sent <- protocol.Type(b[0]):
		default:
		}
	}
	return n, err
}

func (c *observedUDP) observeError(err error) {
	if isTemporaryUDPError(err) {
		select {
		case c.refused <- struct{}{}:
		default:
		}
	}
}

type fakeUDPTestDevice struct {
	net.Conn
	mtu int
}

func (d fakeUDPTestDevice) Name() string { return "veilnet-test" }
func (d fakeUDPTestDevice) MTU() int     { return d.mtu }

func TestEncryptedUDP(t *testing.T) {
	for _, tt := range []struct {
		name          string
		late, restart bool
		mtu           uint16
	}{
		{name: "gói đầu tiên xác nhận khóa", mtu: 1320},
		{name: "server lên muộn", late: true, mtu: 1320},
		{name: "cổng server đóng rồi mở lại", restart: true, mtu: 1320},
		{name: "từ chối MTU vượt giới hạn", mtu: 1501},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := udpListener(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			addr, ok := server.LocalAddr().(*net.UDPAddr)
			if !ok {
				t.Fatal("địa chỉ listener không phải UDP")
			}
			if tt.late {
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
			}
			clientConn, err := net.DialUDP("udp4", nil, addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = clientConn.Close() })
			conn := &observedUDP{UDPConn: clientConn, sent: make(chan protocol.Type, 16), refused: make(chan struct{}, 4)}
			deviceConn, host := net.Pipe()
			t.Cleanup(func() { _ = deviceConn.Close(); _ = host.Close() })
			if err := host.SetDeadline(time.Now().Add(udpTestTimeout)); err != nil {
				t.Fatal(err)
			}
			clientKey := testKeyPair(t)
			serverKey := testKeyPair(t)
			responder := veilcrypto.NewResponder(serverKey, func(pub [32]byte) (string, bool, error) {
				return "lab-udp", pub == clientKey.Public, nil
			}, veilcrypto.NewMemoryTimestamps())
			cfg := protocol.TunnelConfig{
				VirtualIP: netip.MustParseAddr("10.8.0.9"), PrefixLen: 24, MTU: tt.mtu,
			}
			wantPrefix := netip.PrefixFrom(cfg.VirtualIP, int(cfg.PrefixLen))
			openTUN := func(name string, mtu int, prefix netip.Prefix) (tun.Device, error) {
				if name != "veilnet-test" || prefix != wantPrefix || mtu != int(cfg.MTU) {
					return nil, fmt.Errorf("cấu hình TUN %s, %s, MTU %d không khớp RESP", name, prefix, mtu)
				}
				return fakeUDPTestDevice{deviceConn, mtu}, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- runEncryptedConn(ctx, conn, "veilnet-test", veilcrypto.NewInitiator(clientKey, serverKey.Public),
					openTUN, 200*time.Millisecond, 8)
			}()
			if tt.late {
				waitUDPWrite(t, conn, done, protocol.TypeInit)
				// Linux trả ECONNREFUSED qua socket connected khi cổng UDP chưa mở.
				if runtime.GOOS == "linux" {
					waitUDPRefused(t, conn, done)
				}
				server = udpListener(t, addr)
			}
			clientAddr, clientIndex, cipher := respondOnUDP(t, server, responder, cfg)
			if cfg.MTU > maxEncryptedMTU {
				if err := waitUDPRun(t, done); err == nil || !strings.Contains(err.Error(), "vượt giới hạn") {
					t.Fatalf("phải từ chối MTU %d: %v", cfg.MTU, err)
				}
				return
			}
			var frame [2048]byte
			n, _, err := server.ReadFromUDP(frame[:])
			if err != nil {
				t.Fatal(err)
			}
			if err := checkConfirmation(cipher, 7, frame[:n]); err != nil {
				t.Fatal(err)
			}
			packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 8, 0, 1, 10, 8, 0, 9}
			if tt.restart {
				waitUDPWrite(t, conn, done, protocol.TypeData)
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := host.Write(packet); err != nil {
					t.Fatal(err)
				}
				waitUDPWrite(t, conn, done, protocol.TypeData)
				if runtime.GOOS == "linux" {
					waitUDPRefused(t, conn, done)
				}
				// Mở lại listener với cùng phiên thử. Khi server mất khóa phiên,
				// việc bắt tay lại toàn bộ thuộc VH-07.
				server = udpListener(t, addr)
			}
			counter, body, err := cipher.Seal(nil, packet)
			if err != nil {
				t.Fatal(err)
			}
			resp := protocol.Data{ReceiverIndex: clientIndex, Counter: counter, Ciphertext: body}
			if _, err := server.WriteToUDP(resp.AppendTo(nil), clientAddr); err != nil {
				t.Fatal(err)
			}
			n, err = host.Read(frame[:])
			if err != nil || !bytes.Equal(frame[:n], packet) {
				t.Fatalf("gói DATA không tới TUN: %v", err)
			}
			cancel()
			if err := waitUDPRun(t, done); err != nil {
				t.Fatalf("client dừng kèm lỗi: %v", err)
			}
		})
	}
}

func udpListener(t *testing.T, addr *net.UDPAddr) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(udpTestTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func testKeyPair(t *testing.T) veilcrypto.KeyPair {
	t.Helper()
	key, err := veilcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func respondOnUDP(t *testing.T, conn *net.UDPConn, responder *veilcrypto.Responder, cfg protocol.TunnelConfig) (*net.UDPAddr, uint32, veilcrypto.Cipher) {
	t.Helper()
	var frame [256]byte
	n, addr, err := conn.ReadFromUDP(frame[:])
	if err != nil {
		t.Fatal(err)
	}
	msg, err := protocol.Decode(frame[:n])
	if err != nil {
		t.Fatal(err)
	}
	init, ok := msg.(*protocol.HandshakeInit)
	if !ok {
		t.Fatalf("kiểu gói bắt tay %T, cần INIT", msg)
	}
	pending, err := responder.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, keys, err := responder.CreateResponse(pending, 7, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Zero()
	cipher, err := veilcrypto.NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDP(resp.AppendTo(nil), addr); err != nil {
		t.Fatal(err)
	}
	return addr, init.SenderIndex, cipher
}

func waitUDPWrite(t *testing.T, conn *observedUDP, done <-chan error, typ protocol.Type) {
	t.Helper()
	timer := time.NewTimer(udpTestTimeout)
	defer timer.Stop()
	for {
		select {
		case sent := <-conn.sent:
			if sent == typ {
				return
			}
		case err := <-done:
			t.Fatalf("client dừng khi chờ gói %s: %v", typ, err)
		case <-timer.C:
			t.Fatalf("không gửi gói %s", typ)
		}
	}
}

func waitUDPRefused(t *testing.T, conn *observedUDP, done <-chan error) {
	t.Helper()
	select {
	case <-conn.refused:
	case err := <-done:
		t.Fatalf("client dừng khi cổng UDP chưa mở: %v", err)
	case <-time.After(udpTestTimeout):
		t.Fatal("không nhận lỗi ICMP từ cổng UDP đã đóng")
	}
}

func waitUDPRun(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(udpTestTimeout):
		t.Fatal("client không dừng")
		return nil
	}
}
