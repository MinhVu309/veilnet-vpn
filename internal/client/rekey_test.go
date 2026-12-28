package client

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

func TestRekeyKeepsTraffic(t *testing.T) {
	server := udpListener(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	addr, ok := server.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("cần địa chỉ UDP")
	}
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	dev, host := net.Pipe()
	defer func() { _ = dev.Close(); _ = host.Close() }()
	if err := host.SetDeadline(time.Now().Add(udpTestTimeout)); err != nil {
		t.Fatal(err)
	}
	local, remote := testKeyPair(t), testKeyPair(t)
	initiator := veilcrypto.NewInitiator(local, remote.Public)
	responder := veilcrypto.NewResponder(remote, func(k [32]byte) (string, bool, error) { return "client", k == local.Public, nil }, veilcrypto.NewMemoryTimestamps())
	cfg := protocol.TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.9"), PrefixLen: 24, MTU: 1300}
	ready := make(chan session, 1)
	errs := make(chan error, 3)
	go func() {
		active, err := handshake(t.Context(), conn, initiator, 250*time.Millisecond, 4)
		if err != nil {
			errs <- err
			return
		}
		ready <- active
	}()
	peer, oldIndex, oldCipher := respondOnUDP(t, server, responder, cfg)
	if err := checkConfirmation(oldCipher, 7, readRekeyPacket(t, server)); err != nil {
		t.Fatal(err)
	}
	var active session
	select {
	case active = <-ready:
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(udpTestTimeout):
		t.Fatal("không có phiên")
	}
	now := time.Now()
	flow := &rotatingSession{current: active, created: now.Add(-veilcrypto.RekeyAfterTime), lastSent: now}
	go func() { errs <- flow.send(conn, dev, 1300) }()
	go func() { errs <- flow.receive(conn, dev, 1300, initiator, time.Second, 4) }()
	msg, err := protocol.Decode(readRekeyPacket(t, server))
	init, ok := msg.(*protocol.HandshakeInit)
	if err != nil || !ok || init.SenderIndex == oldIndex {
		t.Fatalf("INIT rekey không hợp lệ: %T, %v", msg, err)
	}
	packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 8, 0, 9, 10, 8, 0, 1}
	if _, err := host.Write(packet); err != nil {
		t.Fatal(err)
	}
	msg, err = protocol.Decode(readRekeyPacket(t, server))
	old, ok := msg.(*protocol.Data)
	if err != nil || !ok || old.ReceiverIndex != 7 {
		t.Fatalf("mất traffic trong khi chờ RESP: %T, %v", msg, err)
	}
	opened, err := oldCipher.Open(nil, old.Counter, old.Ciphertext)
	if err != nil || !bytes.Equal(opened, packet) {
		t.Fatalf("DATA khóa cũ: %v", err)
	}
	pending, err := responder.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, keys, err := responder.CreateResponse(pending, 8, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := veilcrypto.NewCipher(keys)
	keys.Zero()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteToUDP(resp.AppendTo(nil), peer); err != nil {
		t.Fatal(err)
	}
	if err := checkConfirmation(fresh, 8, readRekeyPacket(t, server)); err != nil {
		t.Fatal(err)
	}
	if _, err := host.Write(packet); err != nil {
		t.Fatal(err)
	}
	msg, err = protocol.Decode(readRekeyPacket(t, server))
	next, ok := msg.(*protocol.Data)
	if err != nil || !ok || next.ReceiverIndex != 8 {
		t.Fatalf("thiếu DATA khóa mới: %T, %v", msg, err)
	}
	opened, err = fresh.Open(nil, next.Counter, next.Ciphertext)
	if err != nil || !bytes.Equal(opened, packet) {
		t.Fatalf("DATA khóa mới: %v", err)
	}
	for _, p := range []struct {
		index uint32
		c     veilcrypto.Cipher
	}{{oldIndex, oldCipher}, {init.SenderIndex, fresh}} {
		counter, ciphertext, err := p.c.Seal(nil, packet)
		if err != nil {
			t.Fatal(err)
		}
		datagram := (&protocol.Data{ReceiverIndex: p.index, Counter: counter, Ciphertext: ciphertext}).AppendTo(nil)
		if _, err := server.WriteToUDP(datagram, peer); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, len(packet))
		if n, err := host.Read(out); err != nil || n != len(packet) || !bytes.Equal(out, packet) {
			t.Fatalf("không nhận được DATA rekey: %v", err)
		}
	}
}

func readRekeyPacket(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	var buf [2048]byte
	n, _, err := conn.ReadFromUDP(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

type countedTestCipher struct {
	veilcrypto.Cipher
}

func (countedTestCipher) Sent() uint64 { return veilcrypto.RekeyAfterMessages }

func TestRekeyLimits(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		byCount bool
		reply   bool
		want    error
	}{
		{"hết lượt thử rồi hết hạn khóa", veilcrypto.RejectAfterTime - 750*time.Millisecond, false, false, veilcrypto.ErrKeyExpired},
		{"đủ số gói dù khóa còn mới", 0, true, true, ErrConfigChanged},
		{"cấu hình đổi sau ngưỡng thời gian", veilcrypto.RekeyAfterTime, false, true, ErrConfigChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := udpListener(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			conn, err := net.Dial("udp4", server.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			local, remote := testKeyPair(t), testKeyPair(t)
			initiator := veilcrypto.NewInitiator(local, remote.Public)
			responder := veilcrypto.NewResponder(remote, func(k [32]byte) (string, bool, error) {
				return "client", k == local.Public, nil
			}, veilcrypto.NewMemoryTimestamps())
			cfg := protocol.TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.9"), PrefixLen: 24, MTU: 1300}
			active := session{localIndex: 1, peerIndex: 7, config: cfg}
			if tc.byCount {
				active.cipher = countedTestCipher{}
			}
			now := time.Now()
			flow := &rotatingSession{current: active, created: now.Add(-tc.age), lastSent: now}
			result := make(chan error, 1)
			retry := 20 * time.Millisecond
			if tc.reply {
				// Server test chỉ trả lời INIT đầu tiên. Máy chậm mà client kịp gửi
				// INIT thứ hai thì RESP bị bỏ qua, nên không cho gửi lại trong lúc chờ.
				retry = udpTestTimeout
			}
			go func() { result <- flow.receive(conn, io.Discard, 1300, initiator, retry, 2) }()
			cfg.VirtualIP = netip.MustParseAddr("10.8.0.10")
			if tc.reply {
				respondOnUDP(t, server, responder, cfg)
			} else {
				for range 2 {
					msg, err := protocol.Decode(readRekeyPacket(t, server))
					if _, ok := msg.(*protocol.HandshakeInit); err != nil || !ok {
						t.Fatalf("cần gói INIT, nhận %T: %v", msg, err)
					}
				}
			}
			select {
			case err := <-result:
				if !errors.Is(err, tc.want) {
					t.Fatalf("receive = %v, cần %v", err, tc.want)
				}
			case <-time.After(udpTestTimeout):
				t.Fatal("receive không kết thúc")
			}
			if !tc.reply {
				if err := server.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				var packet [2048]byte
				if _, _, err := server.ReadFromUDP(packet[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("đã hết lượt thử, read = %v", err)
				}
			}
		})
	}
}
