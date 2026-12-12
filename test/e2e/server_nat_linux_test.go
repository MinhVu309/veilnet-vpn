//go:build e2e && linux

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

const (
	ipForwardPath = "/proc/sys/net/ipv4/ip_forward"
	// natPrevFile là tên file netcfg ghi trong stateDir (internal/netcfg).
	natPrevFile = "ip_forward.prev"
	// pingMTUPayload: 1372 + 8 (ICMP) + 20 (IP) = 1400 = MTU của TUN, cờ -M do cấm phân mảnh.
	pingMTUPayload = "1372"
)

// natServerConfig sinh server.yaml bật nat do server tự quản (không dùng
// deploy/nat.sh). stateDir là thư mục tạm của test để không đụng /run/veilnet
// của host. wan trống thì để netcfg tự dò theo default route.
func natServerConfig(t *testing.T, dir, keyFile, wan, stateDir string) string {
	t.Helper()
	return writeFile(t, dir, "server-nat.yaml", fmt.Sprintf(`listen: 0.0.0.0:%s
privateKeyFile: %s
tun: { name: %s, mtu: 1400 }
network: 10.8.0.0/24
dns: 1.1.1.1
db: %s
nat: { enabled: true, wanInterface: %q, stateDir: %s }
`, listenPort, keyFile, tunName, filepath.Join(dir, "veilnet.db.unused"), wan, stateDir))
}

// readIPForward đọc net.ipv4.ip_forward của netns server ("0" hoặc "1").
func readIPForward(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := runInNetns(ctx, nsServer, "cat", ipForwardPath)
	if err != nil {
		t.Fatalf("đọc ip_forward trong netns %s: %v\n%s", nsServer, err, out)
	}
	return strings.TrimSpace(out)
}

// writeIPForward đặt net.ipv4.ip_forward của netns server (giá trị "trước khi chạy").
func writeIPForward(t *testing.T, v string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := runInNetns(ctx, nsServer, "bash", "-c", `echo "$1" > `+ipForwardPath, "_", v); err != nil {
		t.Fatalf("ghi ip_forward=%s trong netns %s: %v\n%s", v, nsServer, err, out)
	}
}

// natRules trả rule NAT của server trong netns server và có tồn tại không.
// Dùng nft nếu có trong PATH (giống netcfg), nếu không thì xét iptables.
func natRules(t *testing.T) (rules string, exists bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := exec.LookPath("nft"); err == nil {
		out, err := runInNetns(ctx, nsServer, "nft", "list", "table", "ip", "veilnet")
		return out, err == nil
	}
	nat, err := runInNetns(ctx, nsServer, "iptables", "-t", "nat", "-S")
	if err != nil {
		t.Fatalf("iptables -t nat -S: %v\n%s", err, nat)
	}
	fwd, err := runInNetns(ctx, nsServer, "iptables", "-S")
	if err != nil {
		t.Fatalf("iptables -S: %v\n%s", err, fwd)
	}
	all := nat + fwd
	return all, strings.Contains(all, "VEILNET_NAT") || strings.Contains(all, "VEILNET_FWD")
}

// waitLog chờ log của p chứa substr (khớp theo chuỗi con, vì slog bao msg tiếng Việt trong dấu nháy).
func waitLog(t *testing.T, p *proc, substr string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !strings.Contains(p.out.String(), substr) {
		if p.exited() {
			t.Fatalf("%s thoát khi chờ log %q: %v\n%s", p.name, substr, p.err, p.out.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("hết %v chờ log %q từ %s\n%s", within, substr, p.name, p.out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestServerManagedNAT kiểm veilnet-server tự bật NAT (nat.enabled: true,
// VU-08) mà không cần deploy/nat.sh: ping và kết nối TCP ra "Internet" giả
// lập 198.51.100.1 qua tunnel thấy IP nguồn là IP WAN của server, ping
// đủ MTU (-M do -s 1372) không bị phân mảnh, và khi server dừng thì bảng
// nftables (hoặc chain iptables) biến mất, ip_forward về giá trị cũ,
// file trạng thái trong stateDir bị xóa. Server chạy 3 lần liên tiếp (ip_forward
// ban đầu lần lượt 0, 1, 0; lần 3 để netcfg tự dò WAN) để chắc không để rule rác.
func TestServerManagedNAT(t *testing.T) {
	requireLab(t)
	_, errNft := exec.LookPath("nft")
	_, errIpt := exec.LookPath("iptables")
	if errNft != nil && errIpt != nil {
		t.Skip("thiếu nft và iptables: netcfg không bật được NAT")
	}
	self := testBinary(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root)
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("# id publicKey [IP tĩnh]\nclient-a %s %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP))
	fakeNet := netip.MustParseAddr(fakeInternetIP)

	if _, exists := natRules(t); exists {
		t.Fatal("netns server đã có rule NAT veilnet trước khi chạy test")
	}

	runs := []struct {
		name, fwdBefore, wan string
	}{
		{"lần 1 ip_forward=0 wan=eth0", "0", "eth0"},
		{"lần 2 ip_forward=1 wan=eth0", "1", "eth0"},
		{"lần 3 ip_forward=0 wan tự dò", "0", ""},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			writeIPForward(t, r.fwdBefore)
			stateDir := t.TempDir()
			cfg := natServerConfig(t, dir, srvKeyFile, r.wan, stateDir)

			srv := startInNetns(t, nsServer, "veilnet-server (nat do server quản)",
				bin.server, "-c", cfg, "--peers", peers)
			waitLink(t, srv, nsServer, tunName)
			waitLog(t, srv, "đã bật NAT", startTimeout)

			if got := readIPForward(t); got != "1" {
				t.Errorf("ip_forward khi server chạy = %s, muốn 1", got)
			}
			rules, exists := natRules(t)
			if !exists {
				t.Fatalf("server đã bật NAT mà không thấy rule veilnet:\n%s", rules)
			}
			if _, err := exec.LookPath("nft"); err == nil {
				for _, want := range []string{"masquerade", "maxseg"} {
					if !strings.Contains(rules, want) {
						t.Errorf("bảng nft veilnet thiếu %q:\n%s", want, rules)
					}
				}
			}
			if _, err := os.Stat(filepath.Join(stateDir, natPrevFile)); err != nil {
				t.Errorf("không thấy file trạng thái trong stateDir: %v", err)
			}

			cliA := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
			if ip := waitReady(t, cliA); ip.String() != clientAStaticIP {
				t.Errorf("client-a nhận %s, muốn IP tĩnh %s", ip, clientAStaticIP)
			}
			if out, err := exec.Command("ip", "-n", nsClientA, "route", "add", fakeInternetIP+"/32", "dev", tunName).CombinedOutput(); err != nil { // #nosec G204 -- đối số cố định.
				t.Fatalf("thêm route %s/32 vào %s trong %s: %v\n%s", fakeInternetIP, tunName, nsClientA, err, out)
			}

			t.Run("ping Internet", func(t *testing.T) { ping(t, nsClientA, fakeNet) })
			t.Run("ping đủ MTU không phân mảnh", func(t *testing.T) {
				ping(t, nsClientA, fakeNet, "-M", "do", "-s", pingMTUPayload)
			})
			t.Run("IP nguồn là IP server", func(t *testing.T) { checkSourceIP(t) })

			// Dừng client trước server để server dọn NAT khi không còn phiên nào.
			cliA.stop(t)
			srv.stop(t) // SIGINT; lỗi dọn NAT làm server thoát mã khác 0 nên stop báo lỗi
			if !srv.exited() {
				t.Fatal("server chưa thoát")
			}
			if !strings.Contains(srv.out.String(), "đã dọn NAT") {
				t.Errorf("log server không có \"đã dọn NAT\":\n%s", srv.out.String())
			}
			if rules, exists := natRules(t); exists {
				t.Errorf("rule NAT veilnet còn sót sau khi server dừng:\n%s", rules)
			}
			if got := readIPForward(t); got != r.fwdBefore {
				t.Errorf("ip_forward sau khi dừng = %s, muốn khôi phục %s", got, r.fwdBefore)
			}
			if _, err := os.Stat(filepath.Join(stateDir, natPrevFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("file trạng thái trong stateDir còn sót: %v", err)
			}
		})
	}
}
