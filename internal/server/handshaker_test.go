package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/ipam"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// realHarness chạy Router với CryptoHandshaker thật (crypto.Responder + ipam)
// trên UDP loopback và TUN giả.
type realHarness struct {
	*routerHarness
	serverPub [32]byte
	devMu     *sync.Mutex // bảo vệ devices: router tra cứu ở goroutine khác
	devices   map[[32]byte]DeviceInfo
	pool      *ipam.Pool
}

// setStaticIP đổi IP tĩnh của thiết bị như PATCH /devices/{id} làm với store.
func (h *realHarness) setStaticIP(pub [32]byte, ip netip.Addr) {
	h.devMu.Lock()
	defer h.devMu.Unlock()
	d := h.devices[pub]
	d.StaticIP = ip
	h.devices[pub] = d
}

type denyAll struct{}

func (denyAll) Allow(netip.Addr, time.Time) bool { return false }

func mustKeyPair(t *testing.T) crypto.KeyPair {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func startReal(t *testing.T, limiter InitLimiter, clients ...crypto.KeyPair) *realHarness {
	t.Helper()
	server := mustKeyPair(t)
	pool, err := ipam.NewPool(testNet)
	if err != nil {
		t.Fatal(err)
	}
	devices := map[[32]byte]DeviceInfo{}
	for i, c := range clients {
		devices[c.Public] = DeviceInfo{ID: string(rune('a' + i)), Enabled: true}
	}
	devMu := &sync.Mutex{}
	lookup := func(_ context.Context, pub [32]byte) (DeviceInfo, error) {
		devMu.Lock()
		defer devMu.Unlock()
		if d, ok := devices[pub]; ok {
			return d, nil
		}
		return DeviceInfo{}, ErrDeviceNotFound
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(pool, &fakeRecorder{}, nil)
	hs, err := NewCryptoHandshaker(server, lookup, m, limiter, TunnelParams{Network: testNet, FullTunnel: true, MTU: 1400, KeepaliveSeconds: 15})
	if err != nil {
		t.Fatal(err)
	}
	dev := newFakeTUN(1400)
	r, err := NewRouter(conn, dev, m, hs, testNet, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &routerHarness{t: t, r: r, m: m, tun: dev, addr: conn.LocalAddr().(*net.UDPAddr), cancel: cancel, done: make(chan error, 1)}
	go func() { h.done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-h.done:
			if err != nil {
				t.Errorf("Run trả lỗi khi dừng: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run không dừng")
		}
	})
	return &realHarness{routerHarness: h, serverPub: server.Public, devMu: devMu, devices: devices, pool: pool}
}

// realConnect handshake bằng crypto.Initiator rồi gửi keepalive xác nhận khóa.
func (h *realHarness) realConnect(kp crypto.KeyPair, idx uint32) (*testClient, protocol.TunnelConfig, bool) {
	t := h.t
	t.Helper()
	c := h.newClient(0, netip.Addr{})
	ini := crypto.NewInitiator(kp, h.serverPub)
	init, err := ini.CreateInit(idx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.write(protocol.Encode(init))
	b, ok := c.read(500 * time.Millisecond)
	if !ok {
		return nil, protocol.TunnelConfig{}, false
	}
	msg, err := protocol.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := msg.(*protocol.HandshakeResponse)
	if !ok {
		t.Fatalf("mong RESP, nhận %s", msg.Type())
	}
	keys, cfg, err := ini.ConsumeResponse(resp)
	if err != nil {
		t.Fatalf("ConsumeResponse: %v", err)
	}
	if c.cipher, err = crypto.NewCipher(keys); err != nil {
		t.Fatal(err)
	}
	c.srvIndex, c.ip = resp.SenderIndex, cfg.VirtualIP
	c.send(nil) // DATA rỗng xác nhận khóa (protocol.md 4.4)
	waitFor(t, func() bool { _, kp, ok := h.m.Table.Route(cfg.VirtualIP); return ok && kp.LocalIndex == c.srvIndex })
	return c, cfg, true
}

func TestRealHandshakePingBothWays(t *testing.T) {
	a, b := mustKeyPair(t), mustKeyPair(t)
	h := startReal(t, nil, a, b)
	ca, cfg, ok := h.realConnect(a, 0x1111)
	if !ok {
		t.Fatal("không nhận RESP")
	}
	if cfg.PrefixLen != 24 || cfg.MTU != 1400 || !cfg.FullTunnel || cfg.KeepaliveSeconds != 15 || !testNet.Contains(cfg.VirtualIP) {
		t.Fatalf("TunnelConfig sai: %+v", cfg)
	}
	if id, _ := h.pool.Lookup(cfg.VirtualIP); id != "a" {
		t.Fatalf("ipam: %s thuộc %q", cfg.VirtualIP, id)
	}

	// client → server: payload trên dây không chứa plaintext.
	ping := ipv4(cfg.VirtualIP, serverIP, "ping-bi-mat")
	ctr, out, err := ca.cipher.Seal(make([]byte, protocol.DataHeaderLen), ping)
	if err != nil {
		t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], ca.srvIndex, ctr)
	if bytes.Contains(out, []byte("ping-bi-mat")) {
		t.Fatal("plaintext lộ trên dây")
	}
	ca.write(out)
	select {
	case got := <-h.tun.out:
		if !bytes.Equal(got, ping) {
			t.Fatal("TUN server nhận sai gói")
		}
	case <-time.After(time.Second):
		t.Fatal("server không ghi gói vào TUN")
	}

	// server → client qua TUN.
	pong := ipv4(serverIP, cfg.VirtualIP, "pong")
	h.tun.in <- pong
	if got, ok := ca.recv(time.Second); !ok || !bytes.Equal(got, pong) {
		t.Fatalf("client không nhận pong: %v", ok)
	}

	// client ↔ client qua server.
	cb, cfgB, ok := h.realConnect(b, 0x2222)
	if !ok || cfgB.VirtualIP == cfg.VirtualIP {
		t.Fatalf("client b: ok=%v ip=%s", ok, cfgB.VirtualIP)
	}
	ab := ipv4(cfg.VirtualIP, cfgB.VirtualIP, "a->b")
	ca.send(ab)
	if got, ok := cb.recv(time.Second); !ok || !bytes.Equal(got, ab) {
		t.Fatal("b không nhận gói từ a")
	}
}

func TestRealHandshakeRejects(t *testing.T) {
	known, stranger := mustKeyPair(t), mustKeyPair(t)
	t.Run("khóa lạ", func(t *testing.T) {
		h := startReal(t, nil, known)
		if _, _, ok := h.realConnect(stranger, 1); ok {
			t.Fatal("khóa lạ nhận được RESP")
		}
		if h.r.Dropped() == 0 {
			t.Fatal("INIT phải bị đếm là bỏ")
		}
	})
	t.Run("thiết bị bị khóa", func(t *testing.T) {
		h := startReal(t, nil, known)
		d := h.devices[known.Public]
		if err := h.m.DisableDevice(d.ID); err != nil && !errors.Is(err, ErrNoSession) {
			t.Fatal(err)
		}
		if _, _, ok := h.realConnect(known, 1); ok {
			t.Fatal("thiết bị bị khóa nhận được RESP")
		}
		if _, ok := h.pool.Lookup(netip.MustParseAddr("10.8.0.2")); ok {
			t.Fatal("không được cấp IP cho thiết bị bị khóa")
		}
	})
	t.Run("giới hạn tốc độ", func(t *testing.T) {
		h := startReal(t, denyAll{}, known)
		if _, _, ok := h.realConnect(known, 1); ok {
			t.Fatal("INIT bị limiter chặn vẫn nhận RESP")
		}
	})
}

// Handshake lại (rekey) giữ IP; phiên cũ vẫn nhận gói tới khi khóa mới được xác nhận.
func TestRealRehandshakeKeepsIP(t *testing.T) {
	a := mustKeyPair(t)
	h := startReal(t, nil, a)
	_, cfg1, ok := h.realConnect(a, 1)
	if !ok {
		t.Fatal("lần 1 không nhận RESP")
	}
	c2, cfg2, ok := h.realConnect(a, 2)
	if !ok || cfg2.VirtualIP != cfg1.VirtualIP {
		t.Fatalf("lần 2: ok=%v ip %s → %s", ok, cfg1.VirtualIP, cfg2.VirtualIP)
	}
	pong := ipv4(serverIP, cfg2.VirtualIP, "sau rekey")
	h.tun.in <- pong
	if got, ok := c2.recv(time.Second); !ok || !bytes.Equal(got, pong) {
		t.Fatal("khóa mới không dùng được")
	}
}

// Issue #90: admin đổi IP tĩnh lúc thiết bị đang online thì rekey vẫn chạy với
// IP của phiên; IP mới chỉ áp dụng khi phiên cũ đã kết thúc.
func TestRealRekeyAfterStaticIPChange(t *testing.T) {
	ip10, ip20 := netip.MustParseAddr("10.8.0.10"), netip.MustParseAddr("10.8.0.20")
	tests := []struct {
		name          string
		before, after netip.Addr // zero = IP động
		wantReconnect netip.Addr
	}{
		{"động sang tĩnh", netip.Addr{}, ip20, ip20},
		{"tĩnh sang tĩnh khác", ip10, ip20, ip20},
		{"tĩnh sang động", ip10, netip.Addr{}, ip10}, // ipam cấp lại IP gần nhất
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := mustKeyPair(t)
			h := startReal(t, nil, a)
			h.setStaticIP(a.Public, tc.before)
			_, first, ok := h.realConnect(a, 1)
			if !ok {
				t.Fatal("không kết nối được lần đầu")
			}
			h.setStaticIP(a.Public, tc.after)

			var c *testClient
			for i := uint32(2); i <= 3; i++ { // rekey hai lần liên tiếp
				var cfg protocol.TunnelConfig
				if c, cfg, ok = h.realConnect(a, i); !ok {
					t.Fatalf("rekey %d bị từ chối", i-1)
				}
				if cfg.VirtualIP != first.VirtualIP {
					t.Fatalf("rekey %d đổi IP %s → %s", i-1, first.VirtualIP, cfg.VirtualIP)
				}
			}
			ping := ipv4(first.VirtualIP, serverIP, "sau rekey")
			c.send(ping)
			select {
			case got := <-h.tun.out:
				if !bytes.Equal(got, ping) {
					t.Fatal("TUN server nhận sai gói")
				}
			case <-time.After(time.Second):
				t.Fatal("tunnel không chạy sau rekey")
			}

			c.send([]byte{ctrlPrefix, ctrlDisconnect})
			waitFor(t, func() bool { _, held := h.pool.Lookup(first.VirtualIP); return !held })
			if _, cfg, ok := h.realConnect(a, 4); !ok || cfg.VirtualIP != tc.wantReconnect {
				t.Fatalf("kết nối lại: ok=%v ip=%s, muốn %s", ok, cfg.VirtualIP, tc.wantReconnect)
			}
		})
	}
}

func TestHandleInitAbortReleasesIP(t *testing.T) {
	pool, _ := ipam.NewPool(testNet)
	m := NewManager(pool, nil, nil)
	if _, err := pool.Allocate("x", netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	m.abortHandshake("x")
	if _, ok := pool.Lookup(netip.MustParseAddr("10.8.0.2")); ok {
		t.Fatal("thiết bị chưa có phiên: IP phải được trả")
	}
	idx := m.Table.Reserve()
	if _, _, ok := m.Table.Lookup(idx); ok {
		t.Fatal("chỉ số đang giữ không được khớp phiên nào")
	}
	m.Table.Unreserve(idx)
}

func TestNewCryptoHandshakerInvalid(t *testing.T) {
	m := NewManager(nil, nil, nil)
	lookup := func(context.Context, [32]byte) (DeviceInfo, error) { return DeviceInfo{}, nil }
	if _, err := NewCryptoHandshaker(crypto.KeyPair{}, lookup, m, nil, TunnelParams{Network: testNet}); err == nil {
		t.Fatal("manager không có allocator phải lỗi")
	}
}
