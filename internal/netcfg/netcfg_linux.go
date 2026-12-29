//go:build linux

package netcfg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	ipForwardSysctlPath = "/proc/sys/net/ipv4/ip_forward"
	prevForwardFileName = "ip_forward.prev"
	cmdTimeout          = 5 * time.Second
)

type sysOps interface {
	LookPath(file string) (string, error)
	Run(name string, stdin string, args ...string) (string, error)
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm os.FileMode) error
	MkdirAll(path string, perm os.FileMode) error
	Remove(path string) error
}

type osSysOps struct{}

func (osSysOps) LookPath(file string) (string, error) { return exec.LookPath(file) }

func (osSysOps) Run(name string, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- tên lệnh cố định trong nội bộ gói (ip, nft, iptables).
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func (osSysOps) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- đường dẫn nội bộ /proc/sys hoặc StateDir đã kiểm soát.
}

func (osSysOps) WriteFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}

func (osSysOps) MkdirAll(path string, perm os.FileMode) error {
	return os.MkdirAll(path, perm)
}

func (osSysOps) Remove(path string) error {
	return os.Remove(path)
}

// Setup bật ip_forward, thiết lập NAT (MASQUERADE) và kẹp MSS bằng nftables (dự phòng iptables).
// Hàm idempotent và trả về Teardown để gỡ sạch cấu hình khi server dừng.
func Setup(cfg Config) (Teardown, error) {
	return setupWithOps(cfg, osSysOps{}, ipForwardSysctlPath)
}

func setupWithOps(rawCfg Config, ops sysOps, sysctlPath string) (Teardown, error) {
	cfg, err := rawCfg.normalize()
	if err != nil {
		return nil, err
	}

	wan := cfg.WANInterface
	if wan == "" {
		out, err := ops.Run("ip", "", "-4", "route", "show", "default")
		if err != nil {
			return nil, fmt.Errorf("netcfg: đọc default route: %w (%s)", err, strings.TrimSpace(out))
		}
		wan, err = detectDefaultWAN(out)
		if err != nil {
			return nil, fmt.Errorf("netcfg: %w", err)
		}
	}

	prevFile := filepath.Join(cfg.StateDir, prevForwardFileName)
	if err := saveAndEnableIPForward(ops, sysctlPath, prevFile); err != nil {
		return nil, err
	}

	useNFT := false
	if _, err := ops.LookPath("nft"); err == nil {
		ruleset := buildNFTRuleset(cfg.TUNName, cfg.VPNSubnet.String(), wan)
		if out, err := ops.Run("nft", ruleset, "-f", "-"); err != nil {
			_ = restoreIPForward(ops, sysctlPath, prevFile)
			return nil, fmt.Errorf("netcfg: nạp nftables: %w (%s)", err, strings.TrimSpace(out))
		}
		useNFT = true
	} else if _, err := ops.LookPath("iptables"); err == nil {
		if err := applyIPTables(ops, cfg.TUNName, cfg.VPNSubnet.String(), wan); err != nil {
			_ = restoreIPForward(ops, sysctlPath, prevFile)
			return nil, err
		}
	} else {
		_ = restoreIPForward(ops, sysctlPath, prevFile)
		return nil, errors.New("netcfg: không tìm thấy nft hoặc iptables trên hệ thống")
	}

	var once sync.Once
	var teardownErr error
	teardown := func() error {
		once.Do(func() {
			teardownErr = cleanupNetwork(ops, sysctlPath, prevFile, useNFT)
		})
		return teardownErr
	}
	return teardown, nil
}

func saveAndEnableIPForward(ops sysOps, sysctlPath, prevFile string) error {
	if _, err := ops.ReadFile(prevFile); errors.Is(err, os.ErrNotExist) {
		curBytes, err := ops.ReadFile(sysctlPath)
		if err != nil {
			return fmt.Errorf("netcfg: đọc %s: %w", sysctlPath, err)
		}
		cur := strings.TrimSpace(string(curBytes))
		if cur != "0" && cur != "1" {
			return fmt.Errorf("netcfg: giá trị ip_forward không hợp lệ %q", cur)
		}
		if err := ops.MkdirAll(filepath.Dir(prevFile), 0o750); err != nil {
			return fmt.Errorf("netcfg: tạo thư mục %s: %w", filepath.Dir(prevFile), err)
		}
		if err := ops.WriteFile(prevFile, []byte(cur+"\n"), 0o600); err != nil {
			return fmt.Errorf("netcfg: lưu trạng thái ip_forward: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("netcfg: đọc %s: %w", prevFile, err)
	}

	curBytes, err := ops.ReadFile(sysctlPath)
	if err != nil {
		return fmt.Errorf("netcfg: đọc %s: %w", sysctlPath, err)
	}
	if strings.TrimSpace(string(curBytes)) == "1" {
		return nil
	}
	if err := ops.WriteFile(sysctlPath, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("netcfg: bật net.ipv4.ip_forward=1: %w", err)
	}
	return nil
}

func restoreIPForward(ops sysOps, sysctlPath, prevFile string) error {
	raw, err := ops.ReadFile(prevFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("netcfg: đọc %s: %w", prevFile, err)
	}
	prev := strings.TrimSpace(string(raw))
	if prev != "0" && prev != "1" {
		return fmt.Errorf("netcfg: giá trị trong %s không hợp lệ (%q)", prevFile, prev)
	}
	if prev == "0" {
		if err := ops.WriteFile(sysctlPath, []byte("0\n"), 0o644); err != nil {
			return fmt.Errorf("netcfg: khôi phục ip_forward=%s: %w", prev, err)
		}
	}
	if err := ops.Remove(prevFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("netcfg: xóa %s: %w", prevFile, err)
	}
	return nil
}

func buildNFTRuleset(tunName, subnet, wan string) string {
	return fmt.Sprintf(`table ip veilnet
delete table ip veilnet
table ip veilnet {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname %q tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    oifname %q tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    iifname %q oifname %q accept
    iifname %q oifname %q ct state established,related accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname %q ip saddr %s masquerade
  }
}
`, tunName, tunName, tunName, wan, wan, tunName, wan, subnet)
}

func applyIPTables(ops sysOps, tunName, subnet, wan string) error {
	cleanupIPTables(ops)
	cmds := [][]string{
		{"-t", "nat", "-N", "VEILNET_NAT"},
		{"-t", "nat", "-A", "VEILNET_NAT", "-s", subnet, "-o", wan, "-j", "MASQUERADE"},
		{"-t", "nat", "-I", "POSTROUTING", "1", "-j", "VEILNET_NAT"},
		{"-N", "VEILNET_FWD"},
		{"-A", "VEILNET_FWD", "-i", tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		{"-A", "VEILNET_FWD", "-o", tunName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		{"-A", "VEILNET_FWD", "-i", tunName, "-o", wan, "-j", "ACCEPT"},
		{"-A", "VEILNET_FWD", "-i", wan, "-o", tunName, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-I", "FORWARD", "1", "-j", "VEILNET_FWD"},
	}
	for _, args := range cmds {
		if out, err := ops.Run("iptables", "", args...); err != nil {
			cleanupIPTables(ops)
			return fmt.Errorf("netcfg: iptables %v: %w (%s)", args, err, strings.TrimSpace(out))
		}
	}
	return nil
}

func cleanupIPTables(ops sysOps) {
	cleanupCmds := [][]string{
		{"-t", "nat", "-D", "POSTROUTING", "-j", "VEILNET_NAT"},
		{"-t", "nat", "-F", "VEILNET_NAT"},
		{"-t", "nat", "-X", "VEILNET_NAT"},
		{"-D", "FORWARD", "-j", "VEILNET_FWD"},
		{"-F", "VEILNET_FWD"},
		{"-X", "VEILNET_FWD"},
	}
	for _, args := range cleanupCmds {
		_, _ = ops.Run("iptables", "", args...)
	}
}

func cleanupNetwork(ops sysOps, sysctlPath, prevFile string, useNFT bool) error {
	var errs []error
	if err := restoreIPForward(ops, sysctlPath, prevFile); err != nil {
		errs = append(errs, err)
	}
	if useNFT {
		// Bỏ qua lỗi nếu bảng đã bị xóa trước đó để đảm bảo idempotent.
		_, _ = ops.Run("nft", "", "delete", "table", "ip", "veilnet")
	} else {
		cleanupIPTables(ops)
	}
	return errors.Join(errs...)
}
