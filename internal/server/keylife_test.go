package server

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// noSweep dùng đồng hồ tiêm và tắt vòng quét, để chỉ kiểm phần chặn khóa quá
// hạn trên đường gửi/nhận.
func noSweep(c *fakeClock) func(*Manager) {
	return func(m *Manager) { useClock(m, c); m.SessionTimeout = 0 }
}

// rekey đóng vai client rekey: handshake thế hệ gen, nhận RESP rồi chuyển
// sang khóa mới. Trả khóa và chỉ số cũ để gửi gói "đến trễ" bằng khóa cũ.
// Người gọi tự gửi keepalive xác nhận khóa.
func (c *testClient) rekey(tag, gen byte) (crypto.Cipher, uint32) {
	c.t.Helper()
	init := &protocol.HandshakeInit{SenderIndex: 0xC0DE0000 | uint32(gen)<<8 | uint32(tag)}
	init.Ephemeral[0], init.Ephemeral[1] = tag, gen
	c.write(protocol.Encode(init))
	b, ok := c.read(2 * time.Second)
	if !ok {
		c.t.Fatal("rekey: không có RESP")
	}
	msg, err := protocol.Decode(b)
	if err != nil {
		c.t.Fatalf("rekey RESP: %v", err)
	}
	resp, ok := msg.(*protocol.HandshakeResponse)
	if !ok || resp.ReceiverIndex != init.SenderIndex {
		c.t.Fatalf("rekey: gói không phải RESP đúng: %T", msg)
	}
	i2r, r2i := fakeKeys(tag, gen)
	nc, err := crypto.NewCipher(crypto.SessionKeys{Send: i2r, Recv: r2i})
	if err != nil {
		c.t.Fatal(err)
	}
	oldC, oldIdx := c.cipher, c.srvIndex
	c.cipher, c.srvIndex = nc, resp.SenderIndex
	return oldC, oldIdx
}

// sendWith gửi DATA bằng một khóa cụ thể (vd khóa cũ sau rekey).
func (c *testClient) sendWith(ci crypto.Cipher, idx uint32, plaintext []byte) {
	c.t.Helper()
	ctr, out, err := ci.Seal(make([]byte, protocol.DataHeaderLen), plaintext)
	if err != nil {
		c.t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], idx, ctr)
	c.write(out)
}

func (h *routerHarness) expectTUN(want []byte) {
	h.t.Helper()
	select {
	case got := <-h.tun.out:
		if string(got) != string(want) {
			h.t.Fatal("gói ghi TUN khác gói client gửi")
		}
	case <-time.After(2 * time.Second):
		h.t.Fatal("gói không tới TUN")
	}
}

func (c *testClient) expectRecv(want []byte) {
	c.t.Helper()
	got, ok := c.recv(2 * time.Second)
	if !ok || string(got) != string(want) {
		c.t.Fatal("client không nhận được gói")
	}
}

func (c *testClient) expectNothing() {
	c.t.Helper()
	if _, ok := c.read(150 * time.Millisecond); ok {
		c.t.Fatal("client nhận gói gửi bằng khóa quá hạn")
	}
}

// TestRouterRejectAfterTime: khóa tuổi 179 s còn dùng, từ 180 s bị từ chối cả
// hai chiều (TUN→client và client→server).
func TestRouterRejectAfterTime(t *testing.T) {
	tests := []struct {
		name string
		age  time.Duration
		ok   bool
	}{
		{"179 s còn dùng", 179 * time.Second, true},
		{"180 s bị từ chối", crypto.RejectAfterTime, false},
		{"300 s bị từ chối", 300 * time.Second, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(t0)
			h := startRouterWith(t, noSweep(clk))
			a := h.connect('a', ipA) // khóa tạo lúc t0
			clk.Set(t0.Add(tc.age))

			down := ipv4(serverIP, ipA, "xuống")
			before := h.r.Dropped()
			h.tun.in <- down
			if tc.ok {
				a.expectRecv(down)
			} else {
				h.waitDropped(before + 1)
				a.expectNothing()
			}

			up := ipv4(ipA, serverIP, "lên")
			before = h.r.Dropped()
			a.send(up)
			if tc.ok {
				h.expectTUN(up)
			} else {
				h.waitDropped(before + 1)
				h.expectNoTUN()
				if s := h.m.ListSessions()[0]; s.RxBytes != 0 {
					t.Fatalf("gói bằng khóa quá hạn vẫn được đếm: %+v", s)
				}
			}
		})
	}
}

// TestRouterForwardToExpiredPeer: chuyển client↔client không Seal bằng khóa
// quá hạn của phiên đích.
func TestRouterForwardToExpiredPeer(t *testing.T) {
	tests := []struct {
		name string
		age  time.Duration // tuổi khóa của b lúc a gửi
		ok   bool
	}{
		{"179 s còn chuyển", 179 * time.Second, true},
		{"180 s bị bỏ", 180 * time.Second, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(t0)
			h := startRouterWith(t, noSweep(clk))
			b := h.connect('b', ipB) // khóa b tạo lúc t0
			clk.Set(t0.Add(170 * time.Second))
			a := h.connect('a', ipA) // khóa a còn mới
			clk.Set(t0.Add(tc.age))

			pkt := ipv4(ipA, ipB, "a->b")
			before := h.r.Dropped()
			a.send(pkt)
			if tc.ok {
				b.expectRecv(pkt)
				return
			}
			h.waitDropped(before + 1)
			b.expectNothing()
			h.expectNoTUN()
		})
	}
}

// TestRouterRekeyBeforeRejectNoLoss: client rekey ở 120 s (handshake mới +
// keepalive xác nhận) thì qua mốc 180 s của khóa cũ không mất gói; khóa cũ
// (previous) vẫn nhận gói đến trễ tới khi quá hạn rồi bị vòng quét bỏ.
func TestRouterRekeyBeforeRejectNoLoss(t *testing.T) {
	clk := newFakeClock(t0)
	h := startRouterWith(t, func(m *Manager) {
		fastExpiry(m, clk)
		m.SessionTimeout = 10 * time.Minute // chỉ kiểm REJECT_AFTER_TIME
	})
	a := h.connect('a', ipA)

	clk.Set(t0.Add(crypto.RekeyAfterTime))
	oldC, oldIdx := a.rekey('a', 1)
	a.send(nil) // keepalive xác nhận khóa mới
	waitFor(t, func() bool {
		_, kp, ok := h.m.Table.Route(ipA)
		return ok && kp.LocalIndex == a.srvIndex
	})

	// Gói đến trễ bằng khóa cũ (tuổi 150 s) vẫn được nhận.
	clk.Set(t0.Add(150 * time.Second))
	late := ipv4(ipA, serverIP, "trễ")
	a.sendWith(oldC, oldIdx, late)
	h.expectTUN(late)

	// Quanh mốc 180 s của khóa cũ: hai chiều vẫn thông bằng khóa mới.
	for _, at := range []time.Duration{179 * time.Second, 181 * time.Second, 299 * time.Second} {
		clk.Set(t0.Add(at))
		down := ipv4(serverIP, ipA, "xuống")
		h.tun.in <- down
		a.expectRecv(down)
		up := ipv4(ipA, serverIP, "lên")
		a.send(up)
		h.expectTUN(up)
	}

	// Khóa cũ đã quá hạn: vòng quét gỡ khỏi bảng, gói bằng nó bị bỏ.
	waitFor(t, func() bool {
		_, _, ok := h.m.Table.Lookup(oldIdx)
		return !ok
	})
	before := h.r.Dropped()
	a.sendWith(oldC, oldIdx, ipv4(ipA, serverIP, "khóa cũ"))
	h.waitDropped(before + 1)
	h.expectNoTUN()
	if len(h.m.ListSessions()) != 1 {
		t.Fatal("phiên bị hủy dù đã rekey kịp")
	}
}

// TestManagerExpireRejectAfterTime: vòng quét hủy phiên chỉ còn khóa quá hạn
// như timeout (giải phóng IP, ghi session end).
func TestManagerExpireRejectAfterTime(t *testing.T) {
	alloc, rec := &fakeAlloc{}, &fakeRecorder{}
	m := NewManager(alloc, rec, nil)
	connect(t, m, "a", ipA, epA, 5, 7) // khóa tạo lúc t0
	kp := m.Table.byDevice["a"].current
	// Gói hợp lệ gần đây: chỉ REJECT_AFTER_TIME mới làm phiên chết.
	kp.lastRecv.Store(t0.Add(179 * time.Second).UnixNano())

	if n := m.Expire(t0.Add(179*time.Second), time.Hour); n != 0 {
		t.Fatal("phiên bị hủy trước 180 s")
	}
	if n := m.Expire(t0.Add(180*time.Second), time.Hour); n != 1 {
		t.Fatal("phiên chỉ còn khóa quá hạn chưa bị hủy")
	}
	if got := alloc.Released(); len(got) != 1 || got[0] != "a" {
		t.Fatalf("Release = %v", got)
	}
	if got := rec.Ended(); len(got) != 1 || got[0] != (endRec{1, 5, 7, ReasonTimeout}) {
		t.Fatalf("RecordSessionEnd = %+v", got)
	}
}

func TestTableExpireRejectAfterTime(t *testing.T) {
	const keep = time.Hour // timeout im lặng rất dài: chỉ kiểm tuổi khóa
	at := func(d time.Duration) time.Time { return t0.Add(d * time.Second) }
	tests := []struct {
		name      string
		setup     func(t *testing.T, tb *Table) // dựng phiên thiết bị "a"
		now       time.Time
		gone      bool // phiên bị hủy hẳn
		routable  bool // còn current để gửi
		wantSlots [3]bool
	}{
		{
			name: "current 179 s còn",
			setup: func(t *testing.T, tb *Table) {
				tb.Confirm(mustNext(t, tb, "a", ipA, 1, at(0)), epA, at(179))
			},
			now: at(179), routable: true, wantSlots: [3]bool{true, false, false},
		},
		{
			name: "current 180 s, không có next: hủy phiên",
			setup: func(t *testing.T, tb *Table) {
				tb.Confirm(mustNext(t, tb, "a", ipA, 1, at(0)), epA, at(179))
			},
			now: at(180), gone: true,
		},
		{
			name: "current quá hạn, next đang chờ: giữ phiên",
			setup: func(t *testing.T, tb *Table) {
				tb.Confirm(mustNext(t, tb, "a", ipA, 1, at(0)), epA, at(1))
				mustNext(t, tb, "a", ipA, 2, at(170))
			},
			now: at(180), wantSlots: [3]bool{false, false, true},
		},
		{
			name: "previous quá hạn bị bỏ, current giữ",
			setup: func(t *testing.T, tb *Table) {
				tb.Confirm(mustNext(t, tb, "a", ipA, 1, at(0)), epA, at(1))
				tb.Confirm(mustNext(t, tb, "a", ipA, 2, at(120)), epA, at(120))
			},
			now: at(180), routable: true, wantSlots: [3]bool{true, false, false},
		},
		{
			name: "previous 179 s còn giữ",
			setup: func(t *testing.T, tb *Table) {
				tb.Confirm(mustNext(t, tb, "a", ipA, 1, at(0)), epA, at(1))
				tb.Confirm(mustNext(t, tb, "a", ipA, 2, at(120)), epA, at(120))
			},
			now: at(179), routable: true, wantSlots: [3]bool{true, true, false},
		},
		{
			name: "next chưa xác nhận quá hạn: hủy phiên",
			setup: func(t *testing.T, tb *Table) {
				mustNext(t, tb, "a", ipA, 1, at(0))
			},
			now: at(180), gone: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := NewTable()
			tc.setup(t, tb)
			s := tb.byDevice["a"]
			// Đánh dấu vừa nhận gói để timeout im lặng không can thiệp.
			for _, kp := range []*Keypair{s.current, s.previous, s.next} {
				if kp != nil {
					kp.lastRecv.Store(tc.now.UnixNano())
				}
			}
			all := []*Keypair{s.current, s.previous, s.next}
			gone := tb.Expire(tc.now, keep)
			if (len(gone) == 1) != tc.gone {
				t.Fatalf("gone = %d, muốn hủy = %v", len(gone), tc.gone)
			}
			if _, _, ok := tb.Route(ipA); ok != tc.routable {
				t.Fatalf("Route ok = %v, muốn %v", ok, tc.routable)
			}
			got := [3]bool{s.current != nil, s.previous != nil, s.next != nil}
			if !tc.gone && got != tc.wantSlots {
				t.Fatalf("current/previous/next = %v, muốn %v", got, tc.wantSlots)
			}
			// Keypair đã bỏ phải rời byIndex, keypair còn giữ thì vẫn tra được.
			for i, kp := range all {
				if kp == nil {
					continue
				}
				_, _, ok := tb.Lookup(kp.LocalIndex)
				if want := !tc.gone && got[i]; ok != want {
					t.Fatalf("slot %d: Lookup ok = %v, muốn %v", i, ok, want)
				}
			}
		})
	}
}

// sealErrCipher giả Cipher đã chạm REJECT_AFTER_MESSAGES: Seal luôn trả lỗi.
type sealErrCipher struct{ fakeCipher }

func (*sealErrCipher) Seal([]byte, []byte) (uint64, []byte, error) {
	return 0, nil, crypto.ErrKeyExpired
}

// TestRouterKeyExpiredErrors gọi thẳng đường gửi/nhận: các trường hợp khóa hết
// hạn đều trả lỗi bọc crypto.ErrKeyExpired (router bỏ gói), không panic.
func TestRouterKeyExpiredErrors(t *testing.T) {
	tests := []struct {
		name   string
		cipher crypto.Cipher
		age    time.Duration
		run    func(r *Router, kp *Keypair) error
	}{
		{"Seal hết counter", &sealErrCipher{}, time.Second, func(r *Router, _ *Keypair) error {
			return r.routeFromTUN(ipv4(serverIP, ipA, "x"))
		}},
		{"TUN→UDP khóa 180 s", &fakeCipher{key: 1}, 180 * time.Second, func(r *Router, _ *Keypair) error {
			return r.routeFromTUN(ipv4(serverIP, ipA, "x"))
		}},
		{"DATA tới khóa 180 s", &fakeCipher{key: 1}, 180 * time.Second, func(r *Router, kp *Keypair) error {
			return r.handleData(&protocol.Data{ReceiverIndex: kp.LocalIndex, Ciphertext: make([]byte, 16)}, epA)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			clk := newFakeClock(t0)
			m := NewManager(nil, nil, nil)
			useClock(m, clk)
			r, err := NewRouter(conn, newFakeTUN(1400), m, nil, testNet, nil)
			if err != nil {
				t.Fatal(err)
			}
			kp, err := m.InstallNext("a", ipA, 9, tc.cipher)
			if err != nil {
				t.Fatal(err)
			}
			m.Table.Confirm(kp, netip.MustParseAddrPort("127.0.0.1:9"), t0)
			clk.Set(t0.Add(tc.age))
			if err := tc.run(r, kp); !errors.Is(err, crypto.ErrKeyExpired) {
				t.Fatalf("err = %v, muốn ErrKeyExpired", err)
			}
		})
	}
}
