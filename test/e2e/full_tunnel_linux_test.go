//go:build e2e && linux

package e2e

import (
	"context"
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
	tunnelDNS = "1.1.1.1"       // dns trong natServerConfig
	labDNS    = "192.0.2.53"    // DNS của client trước khi bật VPN (TEST-NET-1)
	clientLAN = "192.168.101.2" // eth0 của client-a (lab/netns-up.sh)
)

// startFullTunnelClient chạy `veilnet up` thật với routing.mode: full. Client
// sửa /etc/resolv.conf, mà trên máy dùng systemd-resolved đó là symlink trỏ ra
// ngoài netns, nên /etc được phủ overlay trong mount namespace riêng và socket
// của systemd-resolved bị che: máy chạy test không bị đổi DNS. Trả thêm đường
// dẫn resolv.conf mà client nhìn thấy.
func startFullTunnelClient(t *testing.T, bin, dir, keyFile string, serverPub [32]byte) (*proc, string) {
	t.Helper()
	cfg := writeFile(t, dir, "veilnet-full.yaml", fmt.Sprintf(`interface: { name: %s, privateKeyFile: %s }
server: { endpoint: "%s:%s", publicKey: %s }
routing: { mode: full }
`, tunName, keyFile, serverWANIP, listenPort, crypto.EncodeKey(serverPub)))
	upper, work := filepath.Join(dir, "etc-upper"), filepath.Join(dir, "etc-work")
	for _, d := range []string{upper, work} {
		if err := os.Mkdir(d, 0o755); err != nil { // #nosec G301 -- lớp trên của /etc, cần đọc được như /etc.
			t.Fatal(err)
		}
	}
	script := `set -e
umount /etc/resolv.conf 2>/dev/null || true
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$2,workdir=$3" /etc
rm -f /etc/resolv.conf
echo "nameserver $4" > /etc/resolv.conf
for d in /run/dbus /run/systemd/resolve; do
  if [ -d "$d" ]; then mount -t tmpfs tmpfs "$d"; fi
done
mkdir -p /run/veilnet-client
mount -t tmpfs -o mode=0700 tmpfs /run/veilnet-client
exec "$0" up --foreground -c "$1"`
	p := startInNetns(t, nsClientA, "veilnet up (full-tunnel)", "sh", "-c", script, bin, cfg, upper, work, labDNS)
	return p, filepath.Join(upper, "resolv.conf")
}

// netOutput chạy lệnh ngắn trong netns client-a và trả output.
func netOutput(t *testing.T, argv ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := runInNetns(ctx, nsClientA, argv...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func readNameservers(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- file do test tạo.
	if err != nil {
		t.Fatal(err)
	}
	var servers []string
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "nameserver" {
			servers = append(servers, f[1])
		}
	}
	return strings.Join(servers, ",")
}

// TestFullTunnelRealClient kiểm full-tunnel bằng client thật (cmd/veilnet) và
// server thật tự bật NAT, không thêm route bằng tay: trước khi bật VPN đích
// "Internet" thấy IP của client, khi bật thì thấy IP server, còn UDP tới server
// vẫn đi đường cũ. Ngắt VPN thì bảng route, DNS và IP nguồn trở về như ban đầu.
func TestFullTunnelRealClient(t *testing.T) {
	requireLab(t)
	_, errNft := exec.LookPath("nft")
	_, errIpt := exec.LookPath("iptables")
	if errNft != nil && errIpt != nil {
		t.Skip("thiếu nft và iptables: server không bật được NAT")
	}
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	client := buildClient(t, root)
	setupLab(t, root)
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("client-a %s %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP))
	srv := startInNetns(t, nsServer, "veilnet-server", bin.server,
		"-c", natServerConfig(t, dir, srvKeyFile, "eth0", t.TempDir()), "--peers", peers)
	waitLink(t, srv, nsServer, tunName)
	waitLog(t, srv, "đã bật NAT", startTimeout)

	routesBefore := netOutput(t, "ip", "-4", "route", "show")
	if got := probeSourceIP(t); got != clientLAN {
		t.Fatalf("trước khi bật VPN đích thấy %q, muốn %s", got, clientLAN)
	}

	cli, resolvConf := startFullTunnelClient(t, client, dir, keyFileA, srvKey.Public)
	waitLink(t, cli, nsClientA, tunName)
	if _, ok := waitTunnel(t, cli, netip.MustParseAddr(serverVIP), time.Now(), readyTimeout); !ok {
		t.Fatalf("client không ping được %s\n%s", serverVIP, cli.out.String())
	}
	// Client đổi route rồi mới đổi DNS, nên DNS mới nghĩa là full-tunnel đã bật xong.
	for deadline := time.Now().Add(readyTimeout); readNameservers(t, resolvConf) != tunnelDNS; time.Sleep(50 * time.Millisecond) {
		if cli.exited() || time.Now().After(deadline) {
			t.Fatalf("nameserver khi bật VPN = %q, muốn %s\n%s", readNameservers(t, resolvConf), tunnelDNS, cli.out.String())
		}
	}

	t.Run("route", func(t *testing.T) {
		if out := netOutput(t, "ip", "-4", "route", "get", fakeInternetIP); !strings.Contains(out, "dev "+tunName) {
			t.Errorf("đường ra Internet không qua %s: %s", tunName, out)
		}
		if out := netOutput(t, "ip", "-4", "route", "get", serverWANIP); !strings.Contains(out, "dev eth0") {
			t.Errorf("UDP tới server không đi qua eth0: %s", out)
		}
	})
	t.Run("ping Internet đủ MTU", func(t *testing.T) {
		ping(t, nsClientA, netip.MustParseAddr(fakeInternetIP), "-M", "do", "-s", pingMTUPayload)
	})
	t.Run("IP nguồn là IP server", func(t *testing.T) { checkSourceIP(t) })

	cli.stop(t)
	t.Run("khôi phục sau khi ngắt", func(t *testing.T) {
		if got := netOutput(t, "ip", "-4", "route", "show"); got != routesBefore {
			t.Errorf("bảng route sau khi ngắt khác ban đầu\ntrước:\n%s\nsau:\n%s", routesBefore, got)
		}
		if got := readNameservers(t, resolvConf); got != labDNS {
			t.Errorf("nameserver sau khi ngắt = %q, muốn %s", got, labDNS)
		}
		if got := probeSourceIP(t); got != clientLAN {
			t.Errorf("sau khi ngắt đích thấy %q, muốn %s", got, clientLAN)
		}
	})
	if srv.exited() {
		t.Fatalf("server thoát giữa chừng: %v", srv.err)
	}
}
