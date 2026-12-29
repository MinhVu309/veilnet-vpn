//go:build linux

package netcfg

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeSysOps struct {
	mu       sync.Mutex
	bins     map[string]string
	files    map[string][]byte
	cmds     []string
	lastNFT  string
	failCmd  string
	routeOut string
}

func newFakeSysOps() *fakeSysOps {
	return &fakeSysOps{
		bins:     map[string]string{"nft": "/usr/sbin/nft"},
		files:    map[string][]byte{"/proc/sys/net/ipv4/ip_forward": []byte("0\n")},
		routeOut: "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100\n",
	}
}

func (f *fakeSysOps) LookPath(file string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.bins[file]; ok {
		return p, nil
	}
	return "", errors.New("executable file not found")
}

func (f *fakeSysOps) Run(name string, stdin string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	full := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, full)
	if f.failCmd != "" && strings.Contains(full, f.failCmd) {
		return "simulated failure", errors.New("exit status 1")
	}
	if name == "nft" && stdin != "" {
		f.lastNFT = stdin
	}
	if name == "ip" && len(args) >= 4 && args[1] == "route" {
		return f.routeOut, nil
	}
	return "", nil
}

func (f *fakeSysOps) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, nil
}

func (f *fakeSysOps) WriteFile(path string, data []byte, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	f.files[path] = cp
	return nil
}

func (f *fakeSysOps) MkdirAll(string, os.FileMode) error { return nil }

func (f *fakeSysOps) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.files[path]; !ok {
		return os.ErrNotExist
	}
	delete(f.files, path)
	return nil
}

func TestSetupNFTablesIdempotentAndTeardown(t *testing.T) {
	ops := newFakeSysOps()
	stateDir := t.TempDir()
	cfg := Config{
		TUNName:   "veilnet0",
		VPNSubnet: netip.MustParsePrefix("10.8.0.0/24"),
		StateDir:  stateDir,
	}

	td1, err := setupWithOps(cfg, ops, ipForwardSysctlPath)
	if err != nil {
		t.Fatalf("Setup 1 thất bại: %v", err)
	}
	if got := strings.TrimSpace(string(ops.files[ipForwardSysctlPath])); got != "1" {
		t.Fatalf("ip_forward = %q, want 1", got)
	}
	prevPath := filepath.Join(stateDir, prevForwardFileName)
	if got := strings.TrimSpace(string(ops.files[prevPath])); got != "0" {
		t.Fatalf("ip_forward.prev = %q, want 0", got)
	}
	if !strings.Contains(ops.lastNFT, `oifname "eth0" ip saddr 10.8.0.0/24 masquerade`) {
		t.Fatalf("nft ruleset thiếu masquerade đúng CIDR:\n%s", ops.lastNFT)
	}

	// Gọi Setup lần 2 (idempotent): không ghi đè ip_forward.prev = 1
	td2, err := setupWithOps(cfg, ops, ipForwardSysctlPath)
	if err != nil {
		t.Fatalf("Setup 2 thất bại: %v", err)
	}
	if got := strings.TrimSpace(string(ops.files[prevPath])); got != "0" {
		t.Fatalf("ip_forward.prev bị ghi đè thành %q, want 0", got)
	}

	// Teardown cả 2 lần đều an toàn và khôi phục ip_forward = 0
	if err := td1(); err != nil {
		t.Fatalf("Teardown 1 thất bại: %v", err)
	}
	if err := td1(); err != nil {
		t.Fatalf("Teardown 1 gọi lặp lại thất bại: %v", err)
	}
	if err := td2(); err != nil {
		t.Fatalf("Teardown 2 thất bại: %v", err)
	}
	if got := strings.TrimSpace(string(ops.files[ipForwardSysctlPath])); got != "0" {
		t.Fatalf("ip_forward sau teardown = %q, want 0", got)
	}
	if _, exists := ops.files[prevPath]; exists {
		t.Fatalf("ip_forward.prev chưa được xóa sau teardown")
	}
}

func TestSetupIPTablesFallback(t *testing.T) {
	ops := newFakeSysOps()
	ops.bins = map[string]string{"iptables": "/usr/sbin/iptables"}
	ops.files[ipForwardSysctlPath] = []byte("1\n")

	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()

	td, err := setupWithOps(cfg, ops, ipForwardSysctlPath)
	if err != nil {
		t.Fatalf("Setup iptables fallback thất bại: %v", err)
	}
	if err := td(); err != nil {
		t.Fatalf("Teardown iptables thất bại: %v", err)
	}
	// Ban đầu ip_forward là 1 thì sau teardown phải giữ nguyên 1
	if got := strings.TrimSpace(string(ops.files[ipForwardSysctlPath])); got != "1" {
		t.Fatalf("ip_forward = %q, want 1", got)
	}
}

func TestSetupValidationAndErrors(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		setup func(*fakeSysOps)
	}{
		{
			name: "bad_tun_name",
			cfg:  Config{TUNName: "bad iface!", VPNSubnet: netip.MustParsePrefix("10.8.0.0/24")},
		},
		{
			name: "bad_subnet_host_bits",
			cfg:  Config{TUNName: "veilnet0", VPNSubnet: netip.MustParsePrefix("10.8.0.1/24")},
		},
		{
			name: "bad_wan_name",
			cfg:  Config{TUNName: "veilnet0", VPNSubnet: netip.MustParsePrefix("10.8.0.0/24"), WANInterface: "../eth0"},
		},
		{
			name:  "no_default_route",
			cfg:   DefaultConfig(),
			setup: func(o *fakeSysOps) { o.routeOut = "10.0.0.0/8 via 10.0.0.1\n" },
		},
		{
			name:  "no_firewall_tool",
			cfg:   DefaultConfig(),
			setup: func(o *fakeSysOps) { o.bins = map[string]string{} },
		},
		{
			name:  "nft_apply_error_rolls_back_ip_forward",
			cfg:   DefaultConfig(),
			setup: func(o *fakeSysOps) { o.failCmd = "nft -f -" },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ops := newFakeSysOps()
			tt.cfg.StateDir = t.TempDir()
			if tt.setup != nil {
				tt.setup(ops)
			}
			td, err := setupWithOps(tt.cfg, ops, ipForwardSysctlPath)
			if err == nil {
				_ = td()
				t.Fatalf("kỳ vọng lỗi ở ca %s nhưng thành công", tt.name)
			}
			if got := strings.TrimSpace(string(ops.files[ipForwardSysctlPath])); got != "0" {
				t.Fatalf("ip_forward không được rollback về 0 (got %q)", got)
			}
		})
	}
}

type readOnlySysctlOps struct {
	*fakeSysOps
}

func (r *readOnlySysctlOps) WriteFile(path string, data []byte, perm os.FileMode) error {
	if path == ipForwardSysctlPath {
		return errors.New("read-only file system")
	}
	return r.fakeSysOps.WriteFile(path, data, perm)
}

func TestSetupSkipsWriteWhenIPForwardAlreadyOne(t *testing.T) {
	base := newFakeSysOps()
	base.files[ipForwardSysctlPath] = []byte("1\n")
	ops := &readOnlySysctlOps{fakeSysOps: base}

	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()

	td, err := setupWithOps(cfg, ops, ipForwardSysctlPath)
	if err != nil {
		t.Fatalf("Setup phải bỏ qua ghi khi ip_forward đã là 1, nhận lỗi: %v", err)
	}
	if err := td(); err != nil {
		t.Fatalf("Teardown phải bỏ qua ghi khi prev=1, nhận lỗi: %v", err)
	}
}
