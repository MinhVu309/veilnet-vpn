package server

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Tiêu chí VU-11: bấm khóa trên admin, client mất kết nối trong ≤ 2 s.
const kickDeadline = 2 * time.Second

func TestRouterKickDisableRealtime(t *testing.T) {
	tests := []struct {
		name       string
		act        func(m *Manager) error
		canRejoin  bool
		wantReason string
	}{
		{"kick", func(m *Manager) error { return m.Kick("dev-a", "admin") }, true, "admin"},
		{"disable", func(m *Manager) error { return m.DisableDevice("dev-a") }, false, ReasonDisabled},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := startRouter(t)
			a := h.connect('a', ipA)

			start := time.Now()
			if err := tc.act(h.m); err != nil {
				t.Fatal(err)
			}
			got, ok := a.recv(kickDeadline)
			elapsed := time.Since(start)
			if !ok || string(got) != string([]byte{ctrlPrefix, ctrlDisconnect}) {
				t.Fatalf("client không nhận DISCONNECT trong %s", kickDeadline)
			}
			if elapsed > kickDeadline {
				t.Fatalf("DISCONNECT tới sau %s, quá %s", elapsed, kickDeadline)
			}
			t.Logf("%s: client nhận DISCONNECT sau %s", tc.name, elapsed)

			// Phiên biến mất ngay; gói client gửi bằng khóa cũ bị bỏ, không vào TUN.
			if len(h.m.ListSessions()) != 0 {
				t.Fatal("còn phiên sau khi hủy")
			}
			before := h.r.Dropped()
			a.send(ipv4(ipA, serverIP, "khóa cũ"))
			h.waitDropped(before + 1)
			h.expectNoTUN()
			h.tun.in <- ipv4(serverIP, ipA, "không phiên")
			if _, ok := a.recv(150 * time.Millisecond); ok {
				t.Fatal("server vẫn gửi cho client đã bị hủy")
			}

			if got := a.handshake('a'); got != tc.canRejoin {
				t.Fatalf("handshake lại = %v, muốn %v", got, tc.canRejoin)
			}
		})
	}
}

// Disable chạy song song với handshake: không bao giờ còn phiên sống của
// thiết bị bị khóa (Manager.InstallNext kiểm và tạo dưới cùng một khóa).
func TestManagerDisableRacesHandshake(t *testing.T) {
	for round := range 50 {
		m := NewManager(nil, nil, nil)
		dev := fmt.Sprintf("d%d", round)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 20 {
				kp, err := m.InstallNext(dev, ipA, 1, &fakeCipher{})
				if errors.Is(err, ErrDeviceDisabled) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				if m.Table.Confirm(kp, epA, t0) {
					m.Confirmed(kp.sess)
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = m.DisableDevice(dev)
		}()
		wg.Wait()
		if _, ok := m.Table.Remove(dev); ok {
			t.Fatalf("vòng %d: thiết bị bị khóa vẫn còn phiên", round)
		}
		if _, err := m.InstallNext(dev, ipA, 1, &fakeCipher{}); !errors.Is(err, ErrDeviceDisabled) {
			t.Fatalf("vòng %d: InstallNext sau Disable = %v", round, err)
		}
	}
}

func TestManagerKickPendingNext(t *testing.T) {
	alloc := &fakeAlloc{}
	m := NewManager(alloc, nil, nil)
	hooks := 0
	m.SetCloseHook(func(*Session, *Keypair) { hooks++ })
	if _, err := m.InstallNext("a", netip.MustParseAddr("10.8.0.5"), 1, &fakeCipher{}); err != nil {
		t.Fatal(err)
	}
	// Chỉ có next (client chưa xác nhận khóa): hủy được, không gửi DISCONNECT
	// vì server chưa được Seal bằng khóa next (mục 4.4).
	if err := m.Kick("a", ""); err != nil {
		t.Fatal(err)
	}
	if hooks != 0 {
		t.Fatal("gửi DISCONNECT bằng khóa chưa xác nhận")
	}
	if len(alloc.Released()) != 1 {
		t.Fatal("IP của phiên đang chờ không được thu hồi")
	}
}
