package server

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock là đồng hồ tiêm được, an toàn khi nhiều goroutine cùng đọc.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock(at time.Time) *fakeClock {
	c := &fakeClock{}
	c.ns.Store(at.UnixNano())
	return c
}

func (c *fakeClock) Now() time.Time       { return time.Unix(0, c.ns.Load()).UTC() }
func (c *fakeClock) Set(at time.Time)     { c.ns.Store(at.UnixNano()) }
func (c *fakeClock) Add(d time.Duration)  { c.ns.Add(int64(d)) }
func useClock(m *Manager, c *fakeClock)   { m.now = c.Now }
func fastExpiry(m *Manager, c *fakeClock) { useClock(m, c); m.ExpiryInterval = 5 * time.Millisecond }

func TestManagerRunExpiry(t *testing.T) {
	alloc, rec := &fakeAlloc{}, &fakeRecorder{}
	m := NewManager(alloc, rec, nil)
	clk := newFakeClock(t0)
	fastExpiry(m, clk)
	connect(t, m, "a", ipA, epA, 5, 7) // gói hợp lệ cuối lúc t0+1s

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.RunExpiry(ctx) }()

	clk.Set(t0.Add(50 * time.Second))
	time.Sleep(50 * time.Millisecond) // vài vòng quét
	if len(m.ListSessions()) != 1 {
		t.Fatal("phiên bị hủy trước SESSION_TIMEOUT")
	}

	clk.Set(t0.Add(62 * time.Second))
	waitFor(t, func() bool { return len(m.ListSessions()) == 0 })
	// Phiên rời bảng trước, Release và RecordSessionEnd chạy ngay sau đó
	// trong goroutine quét: chờ cả hai xong rồi mới kiểm.
	waitFor(t, func() bool { return len(rec.Ended()) == 1 })
	if !slices.Equal(alloc.Released(), []string{"a"}) {
		t.Fatalf("Release = %v", alloc.Released())
	}
	if got := rec.Ended(); len(got) != 1 || got[0] != (endRec{1, 5, 7, ReasonTimeout}) {
		t.Fatalf("RecordSessionEnd = %+v", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunExpiry không dừng theo context")
	}
}

func TestManagerRunExpiryDisabledAndDefaultInterval(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
	}{
		{"tắt", 0},
		{"chu kỳ mặc định", time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			m.SessionTimeout = tc.timeout
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- m.RunExpiry(ctx) }()
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("RunExpiry không dừng")
			}
		})
	}
}

func TestTableExpirePreviousKey(t *testing.T) {
	tb := NewTable()
	k1 := mustNext(t, tb, "a", ipA, 1, t0)
	tb.Confirm(k1, epA, t0)
	k2 := mustNext(t, tb, "a", ipA, 2, t0.Add(50*time.Second))
	tb.Confirm(k2, epA, t0.Add(50*time.Second))

	// Khóa cũ còn nhận gói đến trễ ngay sau rekey.
	if _, _, ok := tb.Lookup(k1.LocalIndex); !ok {
		t.Fatal("previous bị bỏ quá sớm")
	}
	if gone := tb.Expire(t0.Add(61*time.Second), time.Minute); len(gone) != 0 {
		t.Fatal("phiên còn current sống mà bị hủy")
	}
	if _, _, ok := tb.Lookup(k1.LocalIndex); ok {
		t.Fatal("previous im lặng quá hạn chưa bị bỏ")
	}
	if _, cur, ok := tb.Route(ipA); !ok || cur != k2 {
		t.Fatal("current bị ảnh hưởng khi bỏ previous")
	}
}

func TestRouterSessionExpiresAndReconnects(t *testing.T) {
	clk := newFakeClock(t0)
	h := startRouterWith(t, func(m *Manager) { fastExpiry(m, clk) })
	a := h.connect('a', ipA) // xác nhận khóa lúc t0

	// Keepalive giữ phiên sống quá mốc 60 s tính từ lúc kết nối.
	clk.Set(t0.Add(40 * time.Second))
	a.send(nil)
	waitFor(t, func() bool {
		_, kp, ok := h.m.Table.Route(ipA)
		return ok && kp.lastRecv.Load() == clk.Now().UnixNano()
	})
	clk.Set(t0.Add(90 * time.Second))
	time.Sleep(50 * time.Millisecond)
	if len(h.m.ListSessions()) != 1 {
		t.Fatal("keepalive không giữ được phiên")
	}

	// Im lặng quá SESSION_TIMEOUT: phiên bị hủy, gói từ TUN bị bỏ.
	clk.Set(t0.Add(101 * time.Second))
	waitFor(t, func() bool { return len(h.m.ListSessions()) == 0 })
	before := h.r.Dropped()
	h.tun.in <- ipv4(serverIP, ipA, "sau timeout")
	h.waitDropped(before + 1)

	// Client handshake lại là chạy tiếp.
	if !a.handshake('a') {
		t.Fatal("không handshake lại được sau timeout")
	}
	a.send(nil)
	waitFor(t, func() bool { return len(h.m.ListSessions()) == 1 })
	h.tun.in <- ipv4(serverIP, ipA, "đã nối lại")
	if _, ok := a.recv(2 * time.Second); !ok {
		t.Fatal("không nhận gói sau khi nối lại")
	}
}
