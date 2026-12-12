//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

func TestNetworkPlan(t *testing.T) {
	endpoint := netip.MustParseAddr("203.0.113.10")
	cfg := protocol.TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.9"), PrefixLen: 24, MTU: 1300, FullTunnel: true}
	for _, tt := range []struct {
		name, mode string
		split      []netip.Prefix
		want       []string
	}{
		{"full", "full", nil, []string{"203.0.113.10/32", "0.0.0.0/1", "128.0.0.0/1"}},
		{"split", "split", []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}, []string{"10.10.0.0/24"}},
		{"split trùng endpoint", "split", []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, []string{"203.0.113.10/32", "203.0.113.0/24"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "ip" || strings.Join(args, " ") != "-4 -j route get 203.0.113.10" {
					t.Fatalf("lệnh: %s %v", name, args)
				}
				return []byte("[{\"dev\":\"eth0\",\"gateway\":\"192.168.101.1\"}]"), nil
			}
			got, err := planNetwork(t.Context(), run, tt.mode, tt.split, cfg, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			var prefixes []string
			for _, r := range got.routes {
				prefixes = append(prefixes, r.prefix.String())
			}
			if !reflect.DeepEqual(prefixes, tt.want) {
				t.Fatalf("route %v, cần %v", prefixes, tt.want)
			}
		})
	}
}

func TestRouteRollback(t *testing.T) {
	p := networkPlan{routes: []routeSpec{
		{prefix: netip.MustParsePrefix("203.0.113.10/32"), via: systemRoute{Device: "eth0", Gateway: "192.168.101.1"}},
		{prefix: netip.MustParsePrefix("0.0.0.0/1")},
		{prefix: netip.MustParsePrefix("128.0.0.0/1")},
	}}
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "down", true: "lỗi khi up"}[fail], func(t *testing.T) {
			var deleted []string
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				switch args[2] {
				case "route":
					return []byte("[]"), nil
				case "add":
					if fail && args[3] == "128.0.0.0/1" {
						return nil, errors.New("lỗi mô phỏng")
					}
				case "del":
					deleted = append(deleted, args[3])
				default:
					t.Fatalf("lệnh ngoài dự kiến: %v", args)
				}
				return nil, nil
			}
			undo, err := p.apply(t.Context(), run, "veilnet0")
			want := []string{"0.0.0.0/1", "203.0.113.10/32"}
			if fail {
				if err == nil {
					t.Fatal("up phải báo lỗi")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err := undo(); err != nil {
					t.Fatal(err)
				}
				want = append([]string{"128.0.0.0/1"}, want...)
			}
			if !reflect.DeepEqual(deleted, want) {
				t.Fatalf("dọn route: %v, cần %v", deleted, want)
			}
		})
	}
}

func TestResolverRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	resolver := resolverFile{path, path + ".bak"}
	old := "# ban đầu\nsearch lab.local\nnameserver 192.0.2.20\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	undo, err := resolver.replace(netip.MustParseAddr("198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(path) // #nosec G304 -- file test trong t.TempDir.
	if err != nil || string(active) != "nameserver 198.51.100.1\n" {
		t.Fatalf("DNS đang chạy: %q %v", active, err)
	}
	stat, err := os.Stat(resolver.backup)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0o600 {
		t.Fatalf("quyền tệp sao lưu: %o", stat.Mode().Perm())
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(path) // #nosec G304 -- file test trong t.TempDir.
	if err != nil || string(out) != old {
		t.Fatalf("DNS sau down: %q %v", out, err)
	}
	if _, err := os.Stat(resolver.backup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bản sao vẫn còn sau khi khôi phục: %v", err)
	}
}

func TestResolverCrashRecovery(t *testing.T) {
	for _, action := range []string{"up", "down"} {
		t.Run(action, func(t *testing.T) {
			dir, socket := temporaryControl(t)
			resolver := resolverFile{filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "resolv.conf.bak")}
			const old = "nameserver 192.0.2.20\n"
			if err := os.WriteFile(resolver.path, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			// Tiến trình chết sau khi đổi DNS và không gọi hàm hoàn tác.
			if _, err := resolver.replace(netip.MustParseAddr("198.51.100.1")); err != nil {
				t.Fatal(err)
			}
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			unlock, err := lockControl(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, lockedErr := callControl(t.Context(), socket, "down", resolver.restore)
			unlock()
			if lockedErr == nil {
				t.Fatal("down không được sửa DNS khi tiến trình khác giữ khóa")
			}
			if _, err := os.Stat(resolver.backup); err != nil {
				t.Fatal("backup phải được giữ khi bị khóa", err)
			}

			switch action {
			case "up":
				_, release, err := openControl(dir, socket, resolver.restore)
				if err != nil {
					t.Fatal(err)
				}
				release()
			case "down":
				if _, err := callControl(t.Context(), socket, "down", resolver.restore); err != nil {
					t.Fatal(err)
				}
			}
			if current, err := os.ReadFile(resolver.path); err != nil || string(current) != old { // #nosec G304 -- tệp kiểm thử.
				t.Fatalf("DNS sau %s: %q %v", action, current, err)
			}
			if _, err := os.Stat(resolver.backup); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("bản sao vẫn còn sau %s: %v", action, err)
			}
		})
	}
}

func TestResolverKeepsBackupWhenRestoreFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	resolver := resolverFile{path, path + ".bak"}
	const original = "nameserver 192.0.2.20\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	restore, err := resolver.replace(netip.MustParseAddr("198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	if err := restore(); err == nil {
		t.Fatal("cần báo lỗi nếu không thể ghi lại DNS")
	}
	snapshot, err := os.ReadFile(resolver.backup) // #nosec G304 -- tệp kiểm thử.
	if err != nil || string(snapshot) != original {
		t.Fatalf("bản sao sau lỗi khôi phục: %q %v", snapshot, err)
	}
}

func TestSystemdResolver(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail string
		want []string
	}{
		{"resolver hoạt động", "", []string{"status veilnet0", "dns veilnet0 198.51.100.1", "domain veilnet0 ~.", "revert veilnet0"}},
		{"lỗi dns", "dns", []string{"status veilnet0", "dns veilnet0 198.51.100.1", "revert veilnet0"}},
		{"lỗi domain", "domain", []string{"status veilnet0", "dns veilnet0 198.51.100.1", "domain veilnet0 ~.", "revert veilnet0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			broken := errors.New("lỗi mô phỏng từ resolvectl")
			run := func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "resolvectl" {
					t.Fatalf("lệnh không mong đợi: %q", name)
				}
				got = append(got, strings.Join(args, " "))
				if args[0] == tc.fail {
					return nil, broken
				}
				return nil, nil
			}
			restore, err := setResolver(t.Context(), run, "veilnet0", netip.MustParseAddr("198.51.100.1"))
			if tc.fail != "" {
				if !errors.Is(err, broken) {
					t.Fatalf("mất lỗi từ resolvectl: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err := restore(); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("lệnh đã gọi %q, cần %q", got, tc.want)
			}
		})
	}
}

func temporaryControl(t *testing.T) (string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vnc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir, filepath.Join(dir, "c.sock")
}

func TestControlDown(t *testing.T) {
	dir, socket := temporaryControl(t)
	recoverDNS := func() error { return nil }
	ready := make(chan error, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- manage(t.Context(), dir, socket, recoverDNS, func(e error) { ready <- e }, func(ctx context.Context, announce func(netip.Prefix, int)) error {
			announce(netip.MustParsePrefix("10.8.0.9/24"), 1300)
			<-ctx.Done()
			return nil
		})
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	status, err := callControl(t.Context(), socket, "status", recoverDNS)
	if err != nil || !strings.Contains(status, "10.8.0.9") {
		t.Fatalf("status: %q %v", status, err)
	}
	status, err = callControl(t.Context(), socket, "down", recoverDNS)
	if err != nil || status != "Đã ngắt kết nối" {
		t.Fatalf("down: %q %v", status, err)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket vẫn còn sau down")
	}
}

func TestControlReportsRestoreErrorAfterCancellation(t *testing.T) {
	dir, socket := temporaryControl(t)
	recoverDNS := func() error { return nil }
	ready := make(chan error, 1)
	stopped := make(chan error, 1)
	restoreErr := errors.New("khôi phục DNS bị lỗi")
	go func() {
		stopped <- manage(t.Context(), dir, socket, recoverDNS, func(e error) { ready <- e }, func(ctx context.Context, announce func(netip.Prefix, int)) error {
			announce(netip.MustParsePrefix("10.8.0.9/24"), 1300)
			<-ctx.Done()
			return errors.Join(fmt.Errorf("đã dừng: %w", ctx.Err()), restoreErr)
		})
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	_, err := callControl(t.Context(), socket, "down", recoverDNS)
	if err == nil || !strings.Contains(err.Error(), restoreErr.Error()) || strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("down mất lỗi khôi phục: %v", err)
	}
	if err := <-stopped; !errors.Is(err, restoreErr) {
		t.Fatal(err)
	}
	status, err := callControl(t.Context(), socket, "status", recoverDNS)
	if err != nil || !strings.Contains(status, restoreErr.Error()) {
		t.Fatalf("status không báo lỗi phiên cuối: %s %v", status, err)
	}
}

func TestOpenControlClearsPreviousError(t *testing.T) {
	dir, socket := temporaryControl(t)
	if err := recordSessionOutcome(dir, errors.New("lỗi phiên trước")); err != nil {
		t.Fatal(err)
	}
	_, release, err := openControl(dir, socket, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if _, err := os.Stat(filepath.Join(dir, "last-error")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("last-error vẫn còn sau khi mở phiên: %v", err)
	}
}

func TestRouteRollbackAfterLinkLoss(t *testing.T) {
	plan := networkPlan{routes: []routeSpec{
		{prefix: netip.MustParsePrefix("203.0.113.10/32"), via: systemRoute{Device: "eth0", Gateway: "192.168.101.1"}},
	}}
	removeErr := errors.New("no such process")
	for _, tc := range []struct {
		name, routes string
		want         error
	}{
		{"kernel removed route", "[]", nil},
		{"route still exists", "[{\"dev\":\"eth0\",\"gateway\":\"192.168.101.1\"}]", removeErr},
		{"cannot verify routes", "invalid", removeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			removed := false
			run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				switch args[2] {
				case "route":
					if removed {
						return []byte(tc.routes), nil
					}
					return []byte("[]"), nil
				case "add":
					return nil, nil
				case "del":
					removed = true
					return nil, removeErr
				default:
					t.Fatalf("unexpected command %v", args)
					return nil, nil
				}
			}
			undo, err := plan.apply(t.Context(), run, "veilnet0")
			if err != nil {
				t.Fatal(err)
			}
			if got := undo(); !errors.Is(got, tc.want) {
				t.Fatalf("undo error: %v, want %v", got, tc.want)
			}
		})
	}
}
