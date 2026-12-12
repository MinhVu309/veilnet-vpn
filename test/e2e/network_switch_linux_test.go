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
	// Mạng "4G" giả lập cho client-a: subnet khác Wi-Fi 192.168.101.0/24, không đi
	// qua NAT của lab nên server thấy cả IP nguồn lẫn cổng mới.
	mobileHostIP   = "192.168.111.1"
	mobileClientIP = "192.168.111.2"
	wifiHostIP     = "192.168.101.1"
	wifiClientIP   = "192.168.101.2"
	hostIfClientA  = "vn-ca-h" // đầu veth phía host của client-a (lab/netns-up.sh)

	// recoverLimit là mục "Xong khi" của VU-10: đổi mạng, tunnel chạy lại dưới 20 s.
	recoverLimit = 20 * time.Second
)

// buildClient build binary client thật (cmd/veilnet) vào thư mục tạm, hoặc
// dùng VEILNET_E2E_BIN/veilnet nếu có.
func buildClient(t *testing.T, root string) string {
	t.Helper()
	if dir := os.Getenv("VEILNET_E2E_BIN"); dir != "" {
		p := filepath.Join(dir, "veilnet")
		if _, err := os.Stat(p); err != nil { // #nosec G304 G703 -- thư mục binary do người chạy test chọn.
			t.Fatalf("VEILNET_E2E_BIN: %v", err)
		}
		return p
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("không thấy lệnh go trong PATH: %v", err)
	}
	dir := t.TempDir()
	cmd := exec.Command(goBin, "build", "-o", dir+string(os.PathSeparator), "./cmd/veilnet") // #nosec G204 -- đối số cố định.
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build client: %v\n%s", err, out)
	}
	return filepath.Join(dir, "veilnet")
}

// startRealClient chạy `veilnet up --foreground` trong netns ns. Thư mục điều
// khiển /run/veilnet-client là tmpfs riêng trong mount namespace mà
// `ip netns exec` tạo, nên không đụng client thật của máy chạy test. Routing
// split không thêm prefix nào: chỉ dùng route 10.8.0.0/24 của TUN, không đổi
// DNS của máy (resolvectl trong netns vẫn nói chuyện với systemd-resolved của host).
func startRealClient(t *testing.T, bin, ns, dir, keyFile string, serverPub [32]byte) *proc {
	t.Helper()
	cfg := writeFile(t, dir, "veilnet-"+ns+".yaml", fmt.Sprintf(`interface: { name: %s, privateKeyFile: %s }
server: { endpoint: "%s:%s", publicKey: %s }
routing: { mode: split }
`, tunName, keyFile, serverWANIP, listenPort, crypto.EncodeKey(serverPub)))
	script := `mkdir -p /run/veilnet-client && mount -t tmpfs -o mode=0700 tmpfs /run/veilnet-client && exec "$0" up --foreground -c "$1"`
	return startInNetns(t, ns, "veilnet up ("+ns+")", "sh", "-c", script, bin, cfg)
}

// netCmd chạy lệnh ip ngắn, trong netns ns hoặc trên host khi ns rỗng.
func netCmd(t *testing.T, ns string, argv ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out string
	var err error
	if ns == "" {
		var b []byte
		b, err = exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput() // #nosec G204 -- đối số do test cố định.
		out = string(b)
	} else {
		out, err = runInNetns(ctx, ns, argv...)
	}
	if err != nil {
		t.Fatalf("%s (netns %q): %v\n%s", strings.Join(argv, " "), ns, err, out)
	}
}

// switchNetwork mô phỏng client đổi đường mạng (Wi-Fi ↔ 4G): IP cũ biến mất
// khỏi eth0, IP mới và default route mới xuất hiện.
func switchNetwork(t *testing.T, clientIP, gateway string) {
	t.Helper()
	netCmd(t, nsClientA, "ip", "-4", "addr", "flush", "dev", "eth0")
	netCmd(t, nsClientA, "ip", "-4", "addr", "add", clientIP+"/24", "dev", "eth0")
	netCmd(t, nsClientA, "ip", "-4", "route", "replace", "default", "via", gateway)
}

// waitTunnel ping dst mỗi giây (timeout 1 s mỗi lần) tới khi có reply hoặc hết
// within; trả thời gian tới reply đầu tiên tính từ start.
func waitTunnel(t *testing.T, client *proc, dst netip.Addr, start time.Time, within time.Duration) (time.Duration, bool) {
	t.Helper()
	for time.Since(start) < within {
		if client.exited() {
			t.Fatalf("client thoát khi đang chờ tunnel phục hồi: %v\n%s", client.err, client.out.String())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := runInNetns(ctx, nsClientA, "ping", "-n", "-c", "1", "-W", "1", dst.String())
		cancel()
		if err == nil {
			return time.Since(start), true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start), false
}

// TestClientNetworkSwitch nghiệm thu VU-10 bằng client thật (cmd/veilnet, có
// VH-07) và server thật (cmd/veilnet-server): client-a đang có tunnel thì đổi
// mạng Wi-Fi → 4G (IP và gateway khác hẳn, cổng nguồn mới), rồi 4G → Wi-Fi.
// Mỗi lần đổi, tunnel phải ping lại được 10.8.0.1 trong dưới 20 s, client giữ
// IP ảo tĩnh và client-b không bị ảnh hưởng.
func TestClientNetworkSwitch(t *testing.T) {
	requireLab(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	client := buildClient(t, root)
	setupLab(t, root)
	dir := t.TempDir()

	// Đầu host của mạng "4G". Netns-down xóa veth nên không cần gỡ riêng.
	netCmd(t, "", "ip", "-4", "addr", "add", mobileHostIP+"/24", "dev", hostIfClientA)

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	keyB, keyFileB := genKeyFile(t, dir, "client-b.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("client-a %s %s\nclient-b %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP, crypto.EncodeKey(keyB.Public)))
	srv := startInNetns(t, nsServer, "veilnet-server", bin.server,
		"-c", encryptedServerConfig(t, dir, srvKeyFile), "--peers", peers)
	waitLink(t, srv, nsServer, tunName)

	cliA := startRealClient(t, client, nsClientA, dir, keyFileA, srvKey.Public)
	cliB := startRealClient(t, client, nsClientB, dir, keyFileB, srvKey.Public)
	waitLink(t, cliA, nsClientA, tunName)
	waitLink(t, cliB, nsClientB, tunName)
	srvVIP := netip.MustParseAddr(serverVIP)
	vipA := netip.MustParseAddr(clientAStaticIP)
	if _, ok := waitTunnel(t, cliA, srvVIP, time.Now(), readyTimeout); !ok {
		t.Fatalf("client-a không ping được %s sau khi kết nối", srvVIP)
	}
	ping(t, nsClientB, vipA)

	steps := []struct {
		name, clientIP, gateway string
	}{
		{"Wi-Fi sang 4G", mobileClientIP, mobileHostIP},
		{"4G về Wi-Fi", wifiClientIP, wifiHostIP},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			start := time.Now()
			switchNetwork(t, s.clientIP, s.gateway)
			took, ok := waitTunnel(t, cliA, srvVIP, start, recoverLimit)
			if !ok {
				t.Fatalf("tunnel chưa chạy lại sau %v (yêu cầu < %v)", took, recoverLimit)
			}
			t.Logf("đổi mạng %s: tunnel ping lại 10.8.0.1 sau %v", s.name, took.Round(10*time.Millisecond))
			// Client-b ping lại được IP ảo tĩnh của client-a: server đã thay phiên cũ,
			// định tuyến theo IP ảo trỏ đúng endpoint mới.
			ping(t, nsClientB, vipA)
			if srv.exited() || cliB.exited() {
				t.Fatalf("tiến trình thoát giữa chừng: server %v, client-b %v", srv.err, cliB.err)
			}
		})
	}
}
