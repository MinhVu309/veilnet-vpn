package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// fakeTUN là tun.Device trong bộ nhớ: gói "từ kernel" đi vào qua in, gói
// server ghi ra TUN đi ra qua out.
type fakeTUN struct {
	in       chan []byte
	out      chan []byte
	mtu      int
	once     sync.Once
	closed   chan struct{}
	writeErr atomic.Pointer[error]
}

func newFakeTUN(mtu int) *fakeTUN {
	return &fakeTUN{in: make(chan []byte, 16), out: make(chan []byte, 16), mtu: mtu, closed: make(chan struct{})}
}

func (f *fakeTUN) Read(buf []byte) (int, error) {
	select {
	case p := <-f.in:
		if len(p) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		return copy(buf, p), nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fakeTUN) Write(p []byte) (int, error) {
	if e := f.writeErr.Load(); e != nil {
		return 0, *e
	}
	select {
	case f.out <- append([]byte(nil), p...):
		return len(p), nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fakeTUN) Name() string { return "fake0" }
func (f *fakeTUN) MTU() int     { return f.mtu }
func (f *fakeTUN) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

var (
	serverIP = netip.MustParseAddr("10.8.0.1")
	clientIP = netip.MustParseAddr("10.8.0.2")
)

// ipv4 dựng gói IPv4 tối giản (header 20 byte + payload).
func ipv4(src, dst netip.Addr, payload string) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	p[9] = 1 // ICMP
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	copy(p[20:], payload)
	return p
}

func plainData(counter uint64, pkt []byte) []byte {
	ct := append(append([]byte(nil), pkt...), make([]byte, protocol.TagLen)...)
	return protocol.Encode(&protocol.Data{ReceiverIndex: 99, Counter: counter, Ciphertext: ct})
}

type harness struct {
	t      *testing.T
	srv    *PlainServer
	tun    *fakeTUN
	client *net.UDPConn
	addr   net.Addr
	done   chan error
	cancel context.CancelFunc
}

func start(t *testing.T) *harness {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dev := newFakeTUN(1400)
	srv, err := NewPlain(conn, dev, clientIP, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &harness{t: t, srv: srv, tun: dev, client: client, addr: conn.LocalAddr(), done: make(chan error, 1), cancel: cancel}
	go func() { h.done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		select {
		case err := <-h.done:
			if err != nil {
				t.Errorf("Run trả lỗi khi dừng: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Run không dừng sau khi hủy context")
		}
	})
	return h
}

func (h *harness) send(b []byte) {
	h.t.Helper()
	if _, err := h.client.WriteTo(b, h.addr); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) expectTUN() []byte {
	h.t.Helper()
	select {
	case p := <-h.tun.out:
		return p
	case <-time.After(2 * time.Second):
		h.t.Fatal("không có gói ghi vào TUN")
		return nil
	}
}

func (h *harness) expectNoTUN() {
	h.t.Helper()
	select {
	case p := <-h.tun.out:
		h.t.Fatalf("không được ghi gói vào TUN: % x", p[:20])
	case <-time.After(100 * time.Millisecond):
	}
}

func (h *harness) expectUDP() *protocol.Data {
	h.t.Helper()
	buf := make([]byte, 2048)
	_ = h.client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := h.client.Read(buf)
	if err != nil {
		h.t.Fatalf("không nhận được UDP: %v", err)
	}
	m, err := protocol.Decode(buf[:n])
	if err != nil {
		h.t.Fatal(err)
	}
	d, ok := m.(*protocol.Data)
	if !ok {
		h.t.Fatalf("nhận %s, muốn DATA", m.Type())
	}
	return d
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("hết thời gian chờ")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPlainPingRoundTrip(t *testing.T) {
	h := start(t)
	req := ipv4(clientIP, serverIP, "ping")
	h.send(plainData(0, req))
	if got := h.expectTUN(); string(got) != string(req) {
		t.Fatalf("TUN nhận % x, muốn % x", got, req)
	}
	ep, ok := h.srv.Endpoint()
	if !ok || ep.String() != h.client.LocalAddr().String() {
		t.Fatalf("endpoint = %v %v, muốn %s", ep, ok, h.client.LocalAddr())
	}

	for i := range uint64(3) {
		reply := ipv4(serverIP, clientIP, "pong")
		h.tun.in <- reply
		d := h.expectUDP()
		if d.ReceiverIndex != PlainReceiverIndex || d.Counter != i {
			t.Fatalf("idx=%d counter=%d, muốn 0/%d", d.ReceiverIndex, d.Counter, i)
		}
		pkt := d.Ciphertext[:len(d.Ciphertext)-protocol.TagLen]
		if string(pkt) != string(reply) {
			t.Fatal("payload trả về sai")
		}
		for _, b := range d.Ciphertext[len(pkt):] {
			if b != 0 {
				t.Fatal("tag plaintext phải là 0")
			}
		}
	}
	// Bộ đếm tăng sau khi gói đã được gửi/ghi, nên chờ goroutine của server cập nhật xong.
	waitFor(t, func() bool { st := h.srv.Stats(); return st.TxPackets == 3 && st.RxPackets == 1 })
	st := h.srv.Stats()
	if st.RxPackets != 1 || st.TxPackets != 3 || st.RxBytes != uint64(len(req)) {
		t.Fatalf("stats = %+v", st)
	}
}

func TestPlainKeepaliveLearnsEndpoint(t *testing.T) {
	h := start(t)
	h.send(plainData(0, nil))
	waitFor(t, func() bool { _, ok := h.srv.Endpoint(); return ok })
	h.expectNoTUN()
}

func TestPlainDropsBadPackets(t *testing.T) {
	h := start(t)
	other := netip.MustParseAddr("10.8.0.3")
	badTag := plainData(0, ipv4(clientIP, serverIP, "x"))
	badTag[len(badTag)-1] = 1
	hs := protocol.Encode(&protocol.HandshakeInit{})
	cases := [][]byte{
		{1, 2, 3}, // rác
		hs,        // handshake chưa hỗ trợ
		badTag,    // tag khác 0
		plainData(0, ipv4(other, serverIP, "spoof")), // IP nguồn giả
		plainData(0, []byte{0x60, 0, 0, 0}),          // không phải IPv4
	}
	for _, c := range cases {
		h.send(c)
	}
	h.expectNoTUN()
	waitFor(t, func() bool { return h.srv.Stats().Dropped >= uint64(len(cases)) })
	if _, ok := h.srv.Endpoint(); ok {
		t.Fatal("gói hỏng không được cập nhật endpoint")
	}
}

func TestPlainTUNDropsWithoutEndpointOrWrongDst(t *testing.T) {
	h := start(t)
	h.tun.in <- ipv4(serverIP, clientIP, "trước khi biết endpoint")
	waitFor(t, func() bool { return h.srv.Stats().Dropped == 1 })

	h.send(plainData(0, nil))
	waitFor(t, func() bool { _, ok := h.srv.Endpoint(); return ok })
	h.tun.in <- ipv4(serverIP, netip.MustParseAddr("10.8.0.9"), "đích lạ")
	h.tun.in <- []byte{0x60}
	h.tun.in <- make([]byte, 2000) // lớn hơn MTU -> ErrShortBuffer
	waitFor(t, func() bool { return h.srv.Stats().Dropped == 4 })
	if h.srv.Stats().TxPackets != 0 {
		t.Fatal("không được gửi gói nào")
	}
}

func TestPlainTUNWriteErrorIsDropped(t *testing.T) {
	h := start(t)
	e := errors.New("ghi lỗi")
	h.tun.writeErr.Store(&e)
	h.send(plainData(0, ipv4(clientIP, serverIP, "x")))
	waitFor(t, func() bool { return h.srv.Stats().Dropped == 1 })
}

func TestPlainRunStopsOnContextCancel(t *testing.T) {
	h := start(t)
	h.cancel()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("Run trả %v, muốn nil", err)
		}
		h.done <- nil
	case <-time.After(2 * time.Second):
		t.Fatal("Run không dừng")
	}
}

func TestPlainRunReturnsLoopError(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dev := newFakeTUN(1400)
	srv, err := NewPlain(conn, dev, clientIP, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = dev.Close() // TUN chết ngoài ý muốn -> Run phải trả lỗi
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(context.Background()) }()
	select {
	case err := <-errc:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run không dừng khi TUN lỗi")
	}
}

func TestNewPlainValidates(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	dev := newFakeTUN(1400)
	for _, tc := range []struct {
		conn net.PacketConn
		dev  *fakeTUN
		ip   netip.Addr
	}{
		{nil, dev, clientIP},
		{conn, nil, clientIP},
		{conn, dev, netip.MustParseAddr("fd00::2")},
	} {
		var err error
		if tc.dev == nil {
			_, err = NewPlain(tc.conn, nil, tc.ip, nil)
		} else {
			_, err = NewPlain(tc.conn, tc.dev, tc.ip, nil)
		}
		if !errors.Is(err, errInvalidSetup) {
			t.Errorf("err = %v", err)
		}
	}
}
