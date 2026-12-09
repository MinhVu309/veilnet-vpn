package server

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	t0   = time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	ipA  = netip.MustParseAddr("10.8.0.2")
	ipB  = netip.MustParseAddr("10.8.0.3")
	epA  = netip.MustParseAddrPort("192.0.2.10:40000")
	epA2 = netip.MustParseAddrPort("198.51.100.7:50000")
)

func mustNext(t *testing.T, tb *Table, dev string, ip netip.Addr, key byte, now time.Time) *Keypair {
	t.Helper()
	kp, err := tb.InstallNext(dev, ip, uint32(key)+1000, &fakeCipher{key: key}, now)
	if err != nil {
		t.Fatalf("InstallNext(%s): %v", dev, err)
	}
	return kp
}

func TestTableNextNotRoutedUntilConfirm(t *testing.T) {
	tb := NewTable()
	kp := mustNext(t, tb, "a", ipA, 1, t0)
	if kp.LocalIndex == 0 {
		t.Fatal("LocalIndex = 0")
	}
	if got, _, ok := tb.Lookup(kp.LocalIndex); !ok || got != kp {
		t.Fatal("Lookup không thấy keypair next")
	}
	if _, _, ok := tb.Route(ipA); ok {
		t.Fatal("next chưa xác nhận đã được định tuyến (vi phạm mục 4.4)")
	}
	if _, ok := kp.sess.Endpoint(); ok {
		t.Fatal("endpoint có trước khi nhận DATA hợp lệ")
	}
	if first := tb.Confirm(kp, epA, t0.Add(time.Second)); !first {
		t.Fatal("Confirm lần đầu phải trả first = true")
	}
	s, cur, ok := tb.Route(ipA)
	if !ok || cur != kp || s.DeviceID != "a" {
		t.Fatalf("Route sau Confirm = %v %v %v", s, cur, ok)
	}
	if ep, _ := s.Endpoint(); ep != epA {
		t.Fatalf("endpoint = %v, muốn %v", ep, epA)
	}
	if first := tb.Confirm(kp, epA2, t0.Add(2*time.Second)); first {
		t.Fatal("Confirm lần hai không được trả first")
	}
	if ep, _ := s.Endpoint(); ep != epA2 {
		t.Fatalf("roaming: endpoint = %v, muốn %v", ep, epA2)
	}
}

func TestTableRekeyRotation(t *testing.T) {
	tb := NewTable()
	k1 := mustNext(t, tb, "a", ipA, 1, t0)
	tb.Confirm(k1, epA, t0)
	k2 := mustNext(t, tb, "a", ipA, 2, t0.Add(time.Minute))

	// Trong lúc chờ xác nhận, server vẫn Seal bằng k1.
	if _, cur, _ := tb.Route(ipA); cur != k1 {
		t.Fatal("rekey: chưa xác nhận mà đã đổi khóa gửi")
	}
	// INIT mới thay next đang chờ: k2 bị bỏ khỏi byIndex.
	k3 := mustNext(t, tb, "a", ipA, 3, t0.Add(time.Minute))
	if _, _, ok := tb.Lookup(k2.LocalIndex); ok {
		t.Fatal("next cũ vẫn còn trong byIndex")
	}
	if first := tb.Confirm(k3, epA, t0.Add(time.Minute)); first {
		t.Fatal("rekey không phải lần kết nối đầu")
	}
	s := k3.sess
	if s.current != k3 || s.previous != k1 || s.next != nil {
		t.Fatalf("xoay sai: current=%p previous=%p next=%p", s.current, s.previous, s.next)
	}
	// Khóa previous vẫn mở được gói đến trễ.
	if _, _, ok := tb.Lookup(k1.LocalIndex); !ok {
		t.Fatal("previous phải còn trong byIndex")
	}
	// Lần rekey tiếp theo hủy previous cũ.
	k4 := mustNext(t, tb, "a", ipA, 4, t0.Add(2*time.Minute))
	tb.Confirm(k4, epA, t0.Add(2*time.Minute))
	if _, _, ok := tb.Lookup(k1.LocalIndex); ok {
		t.Fatal("previous cũ phải bị hủy")
	}
	// Confirm bằng keypair đã xoay không đổi gì.
	if tb.Confirm(k3, epA, t0.Add(2*time.Minute)) || s.current != k4 {
		t.Fatal("Confirm bằng previous làm đổi current")
	}
	if len(tb.byIndex) != 2 {
		t.Fatalf("byIndex có %d mục, muốn 2 (current + previous)", len(tb.byIndex))
	}
}

func TestTableIPConflict(t *testing.T) {
	tb := NewTable()
	ka := mustNext(t, tb, "a", ipA, 1, t0)
	tb.Confirm(ka, epA, t0)
	if _, err := tb.InstallNext("b", ipA, 9, &fakeCipher{}, t0); err == nil {
		t.Fatal("cấp trùng IP ảo của thiết bị khác phải lỗi")
	}
}

func TestTableRemove(t *testing.T) {
	tb := NewTable()
	k1 := mustNext(t, tb, "a", ipA, 1, t0)
	tb.Confirm(k1, epA, t0)
	k2 := mustNext(t, tb, "a", ipA, 2, t0)
	if _, ok := tb.Remove("a"); !ok {
		t.Fatal("Remove phiên có thật trả false")
	}
	if _, ok := tb.Remove("a"); ok {
		t.Fatal("Remove lần hai phải trả false")
	}
	for _, kp := range []*Keypair{k1, k2} {
		if _, _, ok := tb.Lookup(kp.LocalIndex); ok {
			t.Fatal("keypair còn sót trong byIndex")
		}
	}
	if _, _, ok := tb.Route(ipA); ok {
		t.Fatal("byIP còn sót")
	}
	// Keypair cũ xác nhận sau khi bị hủy không được hồi sinh phiên.
	if tb.Confirm(k2, epA, t0) {
		t.Fatal("Confirm keypair đã hủy trả first")
	}
	if _, _, ok := tb.Route(ipA); ok {
		t.Fatal("phiên bị hồi sinh sau Remove")
	}
}

func TestTableExpire(t *testing.T) {
	const timeout = 60 * time.Second
	tests := []struct {
		name      string
		setup     func(tb *Table)
		at        time.Duration
		wantGone  int
		wantRoute bool
	}{
		{"next không xác nhận", func(tb *Table) { mustNext(t, tb, "a", ipA, 1, t0) }, 61 * time.Second, 1, false},
		{"next còn hạn", func(tb *Table) { mustNext(t, tb, "a", ipA, 1, t0) }, 59 * time.Second, 0, false},
		{"current im lặng", func(tb *Table) {
			kp := mustNext(t, tb, "a", ipA, 1, t0)
			tb.Confirm(kp, epA, t0)
		}, 61 * time.Second, 1, false},
		{"current còn gói", func(tb *Table) {
			kp := mustNext(t, tb, "a", ipA, 1, t0)
			tb.Confirm(kp, epA, t0.Add(30*time.Second))
		}, 61 * time.Second, 0, true},
		{"current sống, next quá hạn", func(tb *Table) {
			kp := mustNext(t, tb, "a", ipA, 1, t0)
			tb.Confirm(kp, epA, t0.Add(50*time.Second))
			mustNext(t, tb, "a", ipA, 2, t0)
		}, 61 * time.Second, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := NewTable()
			tc.setup(tb)
			gone := tb.Expire(t0.Add(tc.at), timeout)
			if len(gone) != tc.wantGone {
				t.Fatalf("gone = %d, muốn %d", len(gone), tc.wantGone)
			}
			if _, _, ok := tb.Route(ipA); ok != tc.wantRoute {
				t.Fatalf("Route ok = %v, muốn %v", ok, tc.wantRoute)
			}
			if s := tb.byDevice["a"]; s != nil && s.next != nil && tc.name == "current sống, next quá hạn" {
				t.Fatal("next quá hạn chưa bị hủy")
			}
		})
	}
}

func TestTableIndexUnique(t *testing.T) {
	tb := NewTable()
	seq := []uint32{0, 7, 7, 8}
	tb.randU32 = func() uint32 { v := seq[0]; seq = seq[1:]; return v }
	k1 := mustNext(t, tb, "a", ipA, 1, t0)
	k2 := mustNext(t, tb, "b", ipB, 2, t0)
	if k1.LocalIndex != 7 || k2.LocalIndex != 8 {
		t.Fatalf("chỉ số = %d, %d; muốn bỏ 0 và giá trị trùng", k1.LocalIndex, k2.LocalIndex)
	}
}

func TestTableConcurrent(t *testing.T) {
	tb := NewTable()
	var wg sync.WaitGroup
	for i := range byte(8) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dev := fmt.Sprintf("d%d", i)
			ip := netip.AddrFrom4([4]byte{10, 8, 0, 10 + i})
			for j := range 200 {
				kp, err := tb.InstallNext(dev, ip, uint32(j), &fakeCipher{}, t0)
				if err != nil {
					t.Error(err)
					return
				}
				tb.Lookup(kp.LocalIndex)
				tb.Confirm(kp, epA, t0)
				tb.Route(ip)
				if j%50 == 0 {
					tb.Remove(dev)
				}
			}
		}()
	}
	wg.Wait()
	for idx, kp := range tb.byIndex {
		if tb.byDevice[kp.sess.DeviceID] != kp.sess {
			t.Fatalf("byIndex[%d] trỏ vào phiên đã xóa", idx)
		}
	}
}
