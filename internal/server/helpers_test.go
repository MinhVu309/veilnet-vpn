package server

import (
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

var serverIP = netip.MustParseAddr("10.8.0.1")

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
