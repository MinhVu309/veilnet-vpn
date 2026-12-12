package server

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// connect tạo phiên đã xác nhận cho thiết bị và cộng byte giả.
func connect(t *testing.T, m *Manager, dev string, ip netip.Addr, ep netip.AddrPort, rx, tx int) *Session {
	t.Helper()
	kp := mustNext(t, m.Table, dev, ip, 1, t0)
	if m.Table.Confirm(kp, ep, t0.Add(time.Second)) {
		m.Confirmed(kp.sess)
	}
	kp.sess.AddRx(rx)
	kp.sess.AddTx(tx)
	return kp.sess
}

func TestManagerListSessions(t *testing.T) {
	m := NewManager(nil, nil, nil)
	connect(t, m, "b", ipB, epA2, 1, 2)
	connect(t, m, "a", ipA, epA, 100, 200)
	mustNext(t, m.Table, "c", netip.MustParseAddr("10.8.0.4"), 3, t0) // chưa xác nhận: không liệt kê

	got := m.ListSessions()
	want := []SessionInfo{
		{DeviceID: "a", VirtualIP: ipA, Endpoint: epA.String(), ConnectedAt: t0.Add(time.Second), LastHandshake: t0, RxBytes: 100, TxBytes: 200},
		{DeviceID: "b", VirtualIP: ipB, Endpoint: epA2.String(), ConnectedAt: t0.Add(time.Second), LastHandshake: t0, RxBytes: 1, TxBytes: 2},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ListSessions =\n%+v\nmuốn\n%+v", got, want)
	}
}

func TestManagerKick(t *testing.T) {
	tests := []struct {
		name, reason, wantReason string
		connected                bool
		wantErr                  error
	}{
		{"có phiên", "admin", "admin", true, nil},
		{"lý do rỗng", "", ReasonKick, true, nil},
		{"không có phiên", "admin", "", false, ErrNoSession},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alloc, rec := &fakeAlloc{}, &fakeRecorder{}
			m := NewManager(alloc, rec, nil)
			var hooked []string
			m.SetCloseHook(func(s *Session, kp *Keypair) { hooked = append(hooked, s.DeviceID) })
			if tc.connected {
				connect(t, m, "a", ipA, epA, 10, 20)
			}
			err := m.Kick("a", tc.reason)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Kick err = %v, muốn %v", err, tc.wantErr)
			}
			if !tc.connected {
				if len(hooked) != 0 || len(alloc.Released()) != 0 {
					t.Fatal("không có phiên mà vẫn gọi hook/Release")
				}
				return
			}
			if !slices.Equal(hooked, []string{"a"}) {
				t.Fatalf("hook DISCONNECT = %v", hooked)
			}
			if !slices.Equal(alloc.Released(), []string{"a"}) {
				t.Fatalf("Release = %v", alloc.Released())
			}
			if got := rec.Ended(); len(got) != 1 || got[0] != (endRec{1, 10, 20, tc.wantReason}) {
				t.Fatalf("RecordSessionEnd = %+v", got)
			}
			if len(m.ListSessions()) != 0 {
				t.Fatal("còn phiên sau Kick")
			}
			if !m.HandshakeAllowed("a") {
				t.Fatal("Kick không được chặn handshake lại")
			}
		})
	}
}

func TestManagerDisableEnable(t *testing.T) {
	alloc, rec := &fakeAlloc{}, &fakeRecorder{}
	m := NewManager(alloc, rec, nil)
	connect(t, m, "a", ipA, epA, 1, 1)
	if err := m.DisableDevice("a"); err != nil {
		t.Fatal(err)
	}
	if m.HandshakeAllowed("a") {
		t.Fatal("thiết bị bị khóa vẫn được handshake")
	}
	if got := rec.Ended(); len(got) != 1 || got[0].reason != ReasonDisabled {
		t.Fatalf("RecordSessionEnd = %+v", got)
	}
	if err := m.DisableDevice("offline"); err != nil {
		t.Fatalf("khóa thiết bị không kết nối: %v", err)
	}
	if m.DisableDevice("") == nil {
		t.Fatal("deviceID rỗng phải lỗi")
	}
	if err := m.EnableDevice("a"); err != nil {
		t.Fatal(err)
	}
	if !m.HandshakeAllowed("a") {
		t.Fatal("EnableDevice không gỡ chặn")
	}
	if err := m.EnableDevice("chua-bi-khoa"); err != nil {
		t.Fatalf("bật thiết bị chưa bị khóa: %v", err)
	}
	if m.EnableDevice("") == nil {
		t.Fatal("deviceID rỗng phải lỗi")
	}
}

func TestManagerDisconnectExpireShutdown(t *testing.T) {
	alloc, rec := &fakeAlloc{}, &fakeRecorder{}
	m := NewManager(alloc, rec, nil)
	hooks := 0
	m.SetCloseHook(func(*Session, *Keypair) { hooks++ })

	connect(t, m, "a", ipA, epA, 0, 0)
	m.Disconnect("a")
	if hooks != 0 {
		t.Fatal("client tự ngắt thì không gửi DISCONNECT ngược lại")
	}

	connect(t, m, "b", ipB, epA2, 0, 0)
	if n := m.Expire(t0.Add(30*time.Second), time.Minute); n != 0 {
		t.Fatalf("Expire sớm: %d", n)
	}
	if n := m.Expire(t0.Add(2*time.Minute), time.Minute); n != 1 {
		t.Fatalf("Expire = %d, muốn 1", n)
	}

	connect(t, m, "c", netip.MustParseAddr("10.8.0.9"), epA, 0, 0)
	m.Shutdown()

	var reasons []string
	for _, e := range rec.Ended() {
		reasons = append(reasons, e.reason)
	}
	if !slices.Equal(reasons, []string{ReasonDisconnect, ReasonTimeout, ReasonShutdown}) {
		t.Fatalf("lý do = %v", reasons)
	}
	if !slices.Equal(alloc.Released(), []string{"a", "b", "c"}) {
		t.Fatalf("Release = %v", alloc.Released())
	}
}

func TestManagerRecorderError(t *testing.T) {
	rec := &fakeRecorder{startErr: errors.New("db hỏng")}
	m := NewManager(nil, rec, nil)
	s := connect(t, m, "a", ipA, epA, 0, 0)
	if s.recordID != 0 {
		t.Fatal("ghi lỗi mà vẫn có recordID")
	}
	if err := m.Kick("a", ""); err != nil {
		t.Fatal(err)
	}
	if len(rec.Ended()) != 0 {
		t.Fatal("không có recordID thì không ghi kết thúc")
	}
}
