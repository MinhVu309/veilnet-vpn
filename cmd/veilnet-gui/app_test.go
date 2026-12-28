package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestParseStatus(t *testing.T) {
	tests := []struct {
		in, state, ip string
	}{
		{"Đã kết nối · IP 10.8.0.2/24 · MTU 1400", StateConnected, "10.8.0.2"},
		{"Đã kết nối", StateConnected, ""},
		{"Đang kết nối", StateConnecting, ""},
		{"Đã ngắt kết nối", StateDisconnected, ""},
		{"Đã ngắt kết nối · Lỗi gần nhất: server đã ngắt phiên VeilNet", StateError, ""},
	}
	for _, tt := range tests {
		state, ip, _ := parseStatus(tt.in)
		if state != tt.state || ip != tt.ip {
			t.Errorf("parseStatus(%q) = %q, %q; muốn %q, %q", tt.in, state, ip, tt.state, tt.ip)
		}
	}
	if _, _, msg := parseStatus("Đã ngắt kết nối · Lỗi gần nhất: hết hạn"); msg != "hết hạn" {
		t.Errorf("thông điệp lỗi = %q", msg)
	}
}

const netDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
veilnet0:  52000     40    0    0    0     0          0         0    31000      30    0    0    0     0       0          0
`

func TestParseNetDev(t *testing.T) {
	rx, tx, ok := parseNetDev(netDev, "veilnet0")
	if !ok || rx != 52000 || tx != 31000 {
		t.Fatalf("veilnet0 = %d, %d, %v", rx, tx, ok)
	}
	if _, _, ok := parseNetDev(netDev, "eth0"); ok {
		t.Fatal("eth0 không có mà vẫn ok")
	}
	if _, _, ok := parseNetDev("x: 1 2", "x"); ok {
		t.Fatal("dòng thiếu cột mà vẫn ok")
	}
}

func TestRates(t *testing.T) {
	t0 := time.Unix(100, 0)
	rx, tx := rates(sample{at: t0, rx: 1000, tx: 500, ok: true}, sample{at: t0.Add(2 * time.Second), rx: 5000, tx: 2500, ok: true})
	if rx != 2000 || tx != 1000 {
		t.Fatalf("rates = %v, %v", rx, tx)
	}
	if rx, tx := rates(sample{}, sample{at: t0, rx: 9, ok: true}); rx != 0 || tx != 0 {
		t.Fatal("chưa có mẫu trước thì tốc độ phải là 0")
	}
	if rx, _ := rates(sample{at: t0, rx: 9, ok: true}, sample{at: t0.Add(time.Second), rx: 1, ok: true}); rx != 0 {
		t.Fatal("bộ đếm reset thì tốc độ phải là 0")
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "veilnet.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInterfaceName(t *testing.T) {
	p := writeConfig(t, "interface: {name: vn1, privateKey: x}\nserver: {endpoint: 1.2.3.4:51900}\n")
	if name, err := interfaceName(p); err != nil || name != "vn1" {
		t.Fatalf("interfaceName = %q, %v", name, err)
	}
	p = writeConfig(t, "server: {endpoint: 1.2.3.4:51900}\n")
	if name, _ := interfaceName(p); name != "veilnet0" {
		t.Fatalf("mặc định = %q", name)
	}
	for _, body := range []string{"interface: {name: a}\n", "[:\n"} {
		if _, err := interfaceName(writeConfig(t, body)); err == nil {
			t.Errorf("%q phải lỗi", body)
		}
	}
	if _, err := interfaceName(filepath.Join(t.TempDir(), "khong-co.yaml")); err == nil {
		t.Error("file không tồn tại phải lỗi")
	}
}

type fakeEngine struct {
	mu      sync.Mutex
	status  string
	upErr   error
	release chan struct{}
	downs   int
	closes  int
}

func (f *fakeEngine) Up(ctx context.Context, _ string) error {
	select {
	case <-f.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upErr == nil {
		f.status = "Đã kết nối · IP 10.8.0.7/24 · MTU 1400"
	}
	return f.upErr
}

func (f *fakeEngine) Down(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downs++
	f.status = "Đã ngắt kết nối"
	return nil
}

func (f *fakeEngine) Close(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes++
	return nil
}

func (f *fakeEngine) Status(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

func newTestApp(t *testing.T, f *fakeEngine) (*App, *time.Time) {
	t.Helper()
	now := time.Unix(1000, 0)
	a := NewApp(f)
	a.now = func() time.Time { return now }
	var rx uint64
	a.stats = func(string) (uint64, uint64, bool) { rx += 4096; return rx, rx / 2, true }
	if err := a.UseConfig(writeConfig(t, "server: {endpoint: 1.2.3.4:51900}\n")); err != nil {
		t.Fatal(err)
	}
	return a, &now
}

func waitState(t *testing.T, a *App, want string) Status {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := a.Status()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("trạng thái %q, muốn %q", st.State, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConnectFlow(t *testing.T) {
	f := &fakeEngine{status: "Đã ngắt kết nối", release: make(chan struct{})}
	a, now := newTestApp(t, f)
	if st := a.Status(); st.State != StateDisconnected || st.ConfigName != "veilnet.yaml" {
		t.Fatalf("ban đầu: %+v", st)
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(); st.State != StateConnecting {
		t.Fatalf("đang bật: %+v", st)
	}
	close(f.release)
	st := waitState(t, a, StateConnected)
	if st.VirtualIP != "10.8.0.7" || !st.StatsSupported {
		t.Fatalf("đã kết nối: %+v", st)
	}
	*now = now.Add(2 * time.Second)
	st = a.Status()
	if st.RxRate != 2048 || st.TxRate != 1024 || st.ConnectedFor != 2 {
		t.Fatalf("tốc độ: %+v", st)
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(); st.State != StateDisconnected || st.RxRate != 0 || f.downs != 1 {
		t.Fatalf("sau khi tắt: %+v", st)
	}
}

func TestConnectError(t *testing.T) {
	f := &fakeEngine{status: "Đã ngắt kết nối", release: make(chan struct{}), upErr: errors.New("server không phản hồi")}
	a, _ := newTestApp(t, f)
	close(f.release)
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	st := waitState(t, a, StateError)
	if st.Message != "server không phản hồi" {
		t.Fatalf("lỗi: %+v", st)
	}
}

func TestCancelWhileConnecting(t *testing.T) {
	f := &fakeEngine{status: "Đã ngắt kết nối", release: make(chan struct{})}
	a, _ := newTestApp(t, f)
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(); st.State != StateDisconnected {
		t.Fatalf("hủy khi đang bắt tay: %+v", st)
	}
}

func TestShutdownClosesEngine(t *testing.T) {
	f := &fakeEngine{status: "Đã ngắt kết nối", release: make(chan struct{})}
	a, _ := newTestApp(t, f)
	close(f.release)
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	waitState(t, a, StateConnected)
	a.shutdown(t.Context())
	if f.closes != 1 || f.downs != 0 {
		t.Fatalf("đóng cửa sổ: Close %d lần, Down %d lần", f.closes, f.downs)
	}
}

func TestConnectNeedsConfig(t *testing.T) {
	if err := NewApp(&fakeEngine{}).Connect(); err == nil {
		t.Fatal("chưa chọn cấu hình mà vẫn bật được")
	}
}
