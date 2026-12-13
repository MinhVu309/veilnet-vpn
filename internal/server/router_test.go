package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

var testNet = netip.MustParsePrefix("10.8.0.0/24")

// fakeHandshaker thay crypto.Responder (VI-05) cho tới VU-07: thiết bị nhận
// ra qua Ephemeral[0]; khóa phiên suy ra từ byte đó và "thế hệ" Ephemeral[1]
// (rekey dùng thế hệ khác để có khóa mới) nên client test tự dựng được cùng
// khóa mà không cần handshake thật.
type fakeHandshaker struct {
	m       *Manager
	devices map[byte]fakeDevice
}

type fakeDevice struct {
	id string
	ip netip.Addr
}

var errFakeUnknown = errors.New("fake: thiết bị lạ")

func fakeKeys(tag, gen byte) (i2r, r2i [32]byte) {
	for i := range i2r {
		i2r[i], r2i[i] = tag, tag^0xff
	}
	i2r[1] ^= gen
	r2i[1] ^= gen
	return
}

func (f *fakeHandshaker) ConsumeInit(_ context.Context, init *protocol.HandshakeInit, _ netip.AddrPort) (HandshakeResult, error) {
	tag := init.Ephemeral[0]
	d, ok := f.devices[tag]
	if !ok || !f.m.HandshakeAllowed(d.id) {
		return HandshakeResult{}, errFakeUnknown
	}
	i2r, r2i := fakeKeys(tag, init.Ephemeral[1])
	return HandshakeResult{
		DeviceID: d.id, VirtualIP: d.ip, PeerIndex: init.SenderIndex,
		Complete: func(local uint32) ([]byte, crypto.SessionKeys, error) {
			resp := protocol.Encode(&protocol.HandshakeResponse{SenderIndex: local, ReceiverIndex: init.SenderIndex})
			return resp, crypto.SessionKeys{Send: r2i, Recv: i2r}, nil
		},
	}, nil
}

type routerHarness struct {
	t      *testing.T
	r      *Router
	m      *Manager
	tun    *fakeTUN
	addr   *net.UDPAddr
	cancel context.CancelFunc
	done   chan error
}

func startRouter(t *testing.T) *routerHarness {
	t.Helper()
	return startRouterWith(t, nil)
}

// startRouterWith cho phép chỉnh Manager (đồng hồ, timeout) trước khi Run.
func startRouterWith(t *testing.T, setup func(*Manager)) *routerHarness {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(&fakeAlloc{}, &fakeRecorder{}, nil)
	hs := &fakeHandshaker{m: m, devices: map[byte]fakeDevice{'a': {"dev-a", ipA}, 'b': {"dev-b", ipB}}}
	if setup != nil {
		setup(m)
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
			t.Error("Run không dừng sau khi hủy context")
		}
	})
	return h
}

// testClient đóng vai client: handshake bằng fake, gửi/nhận DATA thật
// (ChaCha20-Poly1305 của internal/crypto).
type testClient struct {
	t        *testing.T
	h        *routerHarness
	conn     *net.UDPConn
	cipher   crypto.Cipher
	srvIndex uint32
	ip       netip.Addr
}

func (h *routerHarness) newClient(tag byte, ip netip.Addr) *testClient {
	t := h.t
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, h.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	i2r, r2i := fakeKeys(tag, 0)
	c, err := crypto.NewCipher(crypto.SessionKeys{Send: i2r, Recv: r2i})
	if err != nil {
		t.Fatal(err)
	}
	return &testClient{t: t, h: h, conn: conn, cipher: c, ip: ip}
}

func (c *testClient) handshake(tag byte) bool {
	c.t.Helper()
	init := &protocol.HandshakeInit{SenderIndex: 0xC0DE0000 | uint32(tag)}
	init.Ephemeral[0] = tag
	c.write(protocol.Encode(init))
	b, ok := c.read(300 * time.Millisecond)
	if !ok {
		return false
	}
	msg, err := protocol.Decode(b)
	if err != nil {
		c.t.Fatalf("RESP: %v", err)
	}
	resp := msg.(*protocol.HandshakeResponse)
	if resp.ReceiverIndex != init.SenderIndex || resp.SenderIndex == 0 {
		c.t.Fatalf("RESP sai chỉ số: %+v", resp)
	}
	c.srvIndex = resp.SenderIndex
	return true
}

func (c *testClient) write(b []byte) {
	c.t.Helper()
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) read(d time.Duration) ([]byte, bool) {
	buf := make([]byte, bufSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(d))
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}

func (c *testClient) send(plaintext []byte) {
	c.t.Helper()
	ctr, out, err := c.cipher.Seal(make([]byte, protocol.DataHeaderLen), plaintext)
	if err != nil {
		c.t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], c.srvIndex, ctr)
	c.write(out)
}

// recv đọc một gói DATA và trả plaintext; ok = false nếu hết giờ.
func (c *testClient) recv(d time.Duration) ([]byte, bool) {
	c.t.Helper()
	b, ok := c.read(d)
	if !ok {
		return nil, false
	}
	msg, err := protocol.Decode(b)
	if err != nil {
		c.t.Fatalf("gói từ server: %v", err)
	}
	data := msg.(*protocol.Data)
	pt, err := c.cipher.Open(nil, data.Counter, data.Ciphertext)
	if err != nil {
		c.t.Fatalf("client không mở được gói: %v", err)
	}
	return pt, true
}

// connect handshake + keepalive xác nhận khóa, chờ phiên có trong ListSessions.
func (h *routerHarness) connect(tag byte, ip netip.Addr) *testClient {
	h.t.Helper()
	c := h.newClient(tag, ip)
	if !c.handshake(tag) {
		h.t.Fatalf("không nhận được RESP cho %c", tag)
	}
	c.send(nil)
	waitFor(h.t, func() bool {
		_, _, ok := h.m.Table.Route(ip)
		return ok
	})
	return c
}

func (h *routerHarness) expectNoTUN() {
	h.t.Helper()
	select {
	case p := <-h.tun.out:
		h.t.Fatalf("không được ghi TUN, nhận %d byte", len(p))
	case <-time.After(150 * time.Millisecond):
	}
}

func (h *routerHarness) waitDropped(n uint64) {
	h.t.Helper()
	waitFor(h.t, func() bool { return h.r.Dropped() >= n })
}

func TestRouterHandshakeAndPing(t *testing.T) {
	h := startRouter(t)
	a := h.newClient('a', ipA)
	if !a.handshake('a') {
		t.Fatal("không có RESP")
	}
	// Chưa có DATA xác nhận khóa: server không gửi gì cho client (mục 4.4).
	h.tun.in <- ipv4(serverIP, ipA, "sớm")
	if _, ok := a.recv(150 * time.Millisecond); ok {
		t.Fatal("server gửi bằng khóa next trước khi xác nhận")
	}
	if len(h.m.ListSessions()) != 0 {
		t.Fatal("phiên chưa xác nhận đã xuất hiện trong ListSessions")
	}

	a.send(nil) // keepalive xác nhận khóa
	waitFor(t, func() bool { return len(h.m.ListSessions()) == 1 })

	ping := ipv4(ipA, serverIP, "ping")
	a.send(ping)
	select {
	case got := <-h.tun.out:
		if string(got) != string(ping) {
			t.Fatal("gói ghi TUN khác gói client gửi")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("không thấy ping trên TUN")
	}

	pong := ipv4(serverIP, ipA, "pong")
	h.tun.in <- pong
	got, ok := a.recv(2 * time.Second)
	if !ok || string(got) != string(pong) {
		t.Fatal("client không nhận được pong")
	}

	// Router tăng TxBytes sau khi WriteTo xong, nên client có thể nhận pong
	// trước khi bộ đếm kịp tăng: chờ bộ đếm thay vì đọc ngay.
	waitFor(t, func() bool { return h.m.ListSessions()[0].TxBytes == uint64(len(pong)) })
	info := h.m.ListSessions()[0]
	if info.DeviceID != "dev-a" || info.RxBytes != uint64(len(ping)) || info.TxBytes != uint64(len(pong)) {
		t.Fatalf("SessionInfo = %+v", info)
	}
	if info.Endpoint != a.conn.LocalAddr().String() {
		t.Fatalf("endpoint = %s, muốn %s", info.Endpoint, a.conn.LocalAddr())
	}
}

func TestRouterClientToClient(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	b := h.connect('b', ipB)

	pkt := ipv4(ipA, ipB, "a->b")
	a.send(pkt)
	got, ok := b.recv(2 * time.Second)
	if !ok || string(got) != string(pkt) {
		t.Fatal("b không nhận được gói từ a")
	}
	h.expectNoTUN()

	back := ipv4(ipB, ipA, "b->a")
	b.send(back)
	got, ok = a.recv(2 * time.Second)
	if !ok || string(got) != string(back) {
		t.Fatal("a không nhận được gói từ b")
	}
}

func TestRouterInternetGoesToTUN(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	pkt := ipv4(ipA, netip.MustParseAddr("1.1.1.1"), "dns")
	a.send(pkt)
	select {
	case got := <-h.tun.out:
		if string(got) != string(pkt) {
			t.Fatal("gói ra Internet bị đổi")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gói ra Internet không vào TUN")
	}
}

func TestRouterDropsSpoofedSource(t *testing.T) {
	tests := []struct {
		name string
		src  netip.Addr
		dst  netip.Addr
	}{
		{"giả IP client khác, ra Internet", ipB, netip.MustParseAddr("1.1.1.1")},
		{"giả IP client khác, tới client", ipB, ipB},
		{"giả IP server", serverIP, netip.MustParseAddr("8.8.8.8")},
		{"IP ngoài dải", netip.MustParseAddr("192.168.1.5"), serverIP},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := startRouter(t)
			a := h.connect('a', ipA)
			b := h.connect('b', ipB)
			before := h.r.Dropped()
			a.send(ipv4(tc.src, tc.dst, "giả"))
			h.waitDropped(before + 1)
			h.expectNoTUN()
			if _, ok := b.recv(100 * time.Millisecond); ok {
				t.Fatal("gói giả mạo tới được b")
			}
			if s := h.m.ListSessions()[0]; s.RxBytes != 0 {
				t.Fatalf("gói giả mạo vẫn được đếm: %+v", s)
			}
		})
	}
}

func TestRouterDropsBadPackets(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	tests := []struct {
		name string
		pkt  func() []byte
	}{
		{"rác", func() []byte { return []byte{0xff, 1, 2} }},
		{"receiver_idx lạ", func() []byte {
			return protocol.Encode(&protocol.Data{ReceiverIndex: a.srvIndex + 1, Ciphertext: make([]byte, 16)})
		}},
		{"tag sai", func() []byte {
			return protocol.Encode(&protocol.Data{ReceiverIndex: a.srvIndex, Counter: 99, Ciphertext: make([]byte, 40)})
		}},
		{"COOKIE_REPLY", func() []byte { return protocol.Encode(&protocol.CookieReply{}) }},
		{"INIT thiết bị lạ", func() []byte {
			m := &protocol.HandshakeInit{SenderIndex: 1}
			m.Ephemeral[0] = 'z'
			return protocol.Encode(m)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := h.r.Dropped()
			a.write(tc.pkt())
			h.waitDropped(before + 1)
		})
	}
	h.expectNoTUN()
	// Gói phát lại (cùng counter) bị bỏ, gói mới vẫn qua.
	ctr, out, _ := a.cipher.Seal(make([]byte, protocol.DataHeaderLen), ipv4(ipA, serverIP, "x"))
	protocol.AppendDataHeader(out[:0], a.srvIndex, ctr)
	a.write(out)
	<-h.tun.out
	before := h.r.Dropped()
	a.write(out)
	h.waitDropped(before + 1)
	h.expectNoTUN()
}

func TestRouterTUNWithoutSession(t *testing.T) {
	h := startRouter(t)
	tests := [][]byte{
		ipv4(serverIP, ipA, "không phiên"),
		{0x60, 0, 0}, // không phải IPv4
	}
	for i, pkt := range tests {
		h.tun.in <- pkt
		h.waitDropped(uint64(i + 1))
	}
}

func TestRouterKickSendsDisconnect(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	if err := h.m.Kick("dev-a", "test"); err != nil {
		t.Fatal(err)
	}
	got, ok := a.recv(2 * time.Second)
	if !ok || string(got) != string([]byte{ctrlPrefix, ctrlDisconnect}) {
		t.Fatalf("client không nhận DISCONNECT: %x", got)
	}
	if len(h.m.ListSessions()) != 0 {
		t.Fatal("còn phiên sau Kick")
	}
	// Kick xong client kết nối lại được; Disable thì không.
	if !a.handshake('a') {
		t.Fatal("sau Kick không handshake lại được")
	}
	if err := h.m.DisableDevice("dev-a"); err != nil {
		t.Fatal(err)
	}
	if a.handshake('a') {
		t.Fatal("thiết bị bị khóa vẫn nhận được RESP")
	}
}

func TestRouterClientDisconnect(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	a.send([]byte{ctrlPrefix, ctrlDisconnect})
	waitFor(t, func() bool { return len(h.m.ListSessions()) == 0 })
	if _, ok := a.recv(100 * time.Millisecond); ok {
		t.Fatal("server không được trả DISCONNECT cho client tự ngắt")
	}
}

func TestRouterRoaming(t *testing.T) {
	h := startRouter(t)
	a := h.connect('a', ipA)
	// Cùng khóa, đổi socket (giống đổi Wi-Fi sang 4G).
	moved, err := net.DialUDP("udp4", nil, h.addr)
	if err != nil {
		t.Fatal(err)
	}
	old := a.conn
	a.conn = moved
	t.Cleanup(func() { _ = old.Close(); _ = moved.Close() })
	a.send(nil)
	waitFor(t, func() bool { return h.m.ListSessions()[0].Endpoint == moved.LocalAddr().String() })

	h.tun.in <- ipv4(serverIP, ipA, "tới chỗ mới")
	if _, ok := a.recv(2 * time.Second); !ok {
		t.Fatal("gói không tới endpoint mới")
	}
}

func TestRouterRunShutsDownSessions(t *testing.T) {
	h := startRouter(t)
	h.connect('a', ipA)
	h.cancel()
	if err := <-h.done; err != nil {
		t.Fatalf("Run = %v", err)
	}
	h.done <- nil // cho Cleanup
	if len(h.m.ListSessions()) != 0 {
		t.Fatal("Run dừng mà còn phiên")
	}
}

func TestRouterNoHandshaker(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	r, err := NewRouter(conn, newFakeTUN(1400), NewManager(nil, nil, nil), nil, testNet, nil)
	if err != nil {
		t.Fatal(err)
	}
	from := netip.MustParseAddrPort("127.0.0.1:9")
	if err := r.handleUDP(context.Background(), protocol.Encode(&protocol.HandshakeInit{}), from); !errors.Is(err, ErrNoHandshaker) {
		t.Fatalf("err = %v, muốn ErrNoHandshaker", err)
	}
}

func TestNewRouterValidates(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	m := NewManager(nil, nil, nil)
	tests := []struct {
		name string
		fn   func() (*Router, error)
	}{
		{"thiếu conn", func() (*Router, error) { return NewRouter(nil, newFakeTUN(1400), m, nil, testNet, nil) }},
		{"thiếu dev", func() (*Router, error) { return NewRouter(conn, nil, m, nil, testNet, nil) }},
		{"thiếu manager", func() (*Router, error) { return NewRouter(conn, newFakeTUN(1400), nil, nil, testNet, nil) }},
		{"dải rỗng", func() (*Router, error) { return NewRouter(conn, newFakeTUN(1400), m, nil, netip.Prefix{}, nil) }},
		{"dải IPv6", func() (*Router, error) {
			return NewRouter(conn, newFakeTUN(1400), m, nil, netip.MustParsePrefix("fd00::/64"), nil)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.fn(); err == nil {
				t.Fatal("muốn lỗi")
			}
		})
	}
}
