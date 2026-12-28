//go:build e2e && linux

package e2e

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

const (
	// fakeInternetIP là 198.51.100.1/32 trên lo của host (lab/netns-up.sh),
	// đóng vai đích "Internet".
	fakeInternetIP = "198.51.100.1"

	// natStateFile do deploy/nat.sh ghi khi `up`. STATE_DIR (/run/veilnet) nằm
	// trên filesystem dùng chung với host, không bị netns cô lập.
	natStateFile = "/run/veilnet/ip_forward.prev"

	tcpProbeTimeout = 15 * time.Second
)

// natScript chạy deploy/nat.sh với action (up/down) trong netns server.
func natScript(ctx context.Context, root, action string) (string, error) {
	return runInNetns(ctx, nsServer, "env",
		"WAN_IFACE=eth0", "VPN_IFACE="+tunName, "VPN_SUBNET=10.8.0.0/24",
		"bash", filepath.Join(root, "deploy", "nat.sh"), action)
}

// TestInternetViaNAT kiểm gói từ client đi ra "Internet" giả lập qua NAT của
// server: server chạy chế độ mã hóa thật, NAT bật bằng chính deploy/nat.sh của
// Trí trong netns server, đích là 198.51.100.1 trên lo của host. Ping phải
// thành công, và kết nối TCP tới đích phải thấy IP nguồn là IP WAN của server
// (203.0.113.10) chứ không phải IP ảo của client (10.8.0.10).
func TestInternetViaNAT(t *testing.T) {
	requireLab(t)
	_, errNft := exec.LookPath("nft")
	_, errIpt := exec.LookPath("iptables")
	if errNft != nil && errIpt != nil {
		t.Skip("thiếu nft và iptables: không bật được NAT bằng deploy/nat.sh")
	}
	if _, err := os.Stat(natStateFile); err == nil {
		t.Skipf("%s đã tồn tại: nat.sh dùng chung STATE_DIR với host, chạy test sẽ đụng trạng thái NAT thật", natStateFile)
	}
	self := testBinary(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root) // đăng ký dọn lab trước, nên lab bị xóa SAU khi NAT đã gỡ
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("# id publicKey [IP tĩnh]\nclient-a %s %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP))

	srv := startInNetns(t, nsServer, "veilnet-server (mã hóa)",
		bin.server, "-c", encryptedServerConfig(t, dir, srvKeyFile), "--peers", peers)
	waitLink(t, srv, nsServer, tunName)

	// Bật NAT bằng script thật. Cleanup đăng ký trước khi chạy `up` để lỡ up
	// lỗi giữa chừng vẫn gỡ sạch và khôi phục ip_forward.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := natScript(ctx, root, "down"); err != nil {
			t.Errorf("nat.sh down: %v\n%s", err, out)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := natScript(ctx, root, "up"); err != nil {
		t.Fatalf("nat.sh up: %v\n%s", err, out)
	}

	cliA := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
	ipA := waitReady(t, cliA)
	if ipA.String() != clientAStaticIP {
		t.Errorf("client-a nhận %s, muốn IP tĩnh %s", ipA, clientAStaticIP)
	}

	// Client test chưa có chế độ full-tunnel thật: đặt route default vào TUN sẽ
	// nuốt luôn UDP tới server nếu không có route ngoại lệ, việc đó để client
	// thật (VH-04) lo. Route /32 tới đích giả lập là đủ để mọi gói tới
	// "Internet" đều đi qua tunnel.
	if out, err := exec.Command("ip", "-n", nsClientA, "route", "add", fakeInternetIP+"/32", "dev", tunName).CombinedOutput(); err != nil { // #nosec G204 -- đối số cố định.
		t.Fatalf("thêm route %s/32 vào %s trong %s: %v\n%s", fakeInternetIP, tunName, nsClientA, err, out)
	}

	t.Run("ping Internet", func(t *testing.T) {
		ping(t, nsClientA, netip.MustParseAddr(fakeInternetIP))
	})
	t.Run("IP nguồn là IP server", func(t *testing.T) {
		checkSourceIP(t)
	})

	if srv.exited() {
		t.Fatalf("server thoát giữa chừng: %v", srv.err)
	}
}

// probeSourceIP mở listener TCP ở đích giả lập (trong tiến trình test, tức
// root netns), cho client-a kết nối tới và trả IP nguồn mà listener thấy.
func probeSourceIP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(fakeInternetIP, "0"))
	if err != nil {
		t.Fatalf("listen %s: %v", fakeInternetIP, err)
	}
	// Đóng listener làm Accept trả lỗi nên goroutine bên dưới luôn thoát.
	acceptDone := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
	})
	go func() {
		defer close(acceptDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			_, _ = conn.Write([]byte(addr.IP.String() + "\n"))
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	ctx, cancel := context.WithTimeout(context.Background(), tcpProbeTimeout)
	defer cancel()
	out, err := runInNetns(ctx, nsClientA, "bash", "-c",
		`exec 3<>/dev/tcp/`+fakeInternetIP+`/"$1" && cat <&3`, "_", port)
	if err != nil {
		t.Fatalf("client-a không kết nối TCP được tới %s:%s: %v\n%s", fakeInternetIP, port, err, out)
	}
	return strings.TrimSpace(out)
}

// checkSourceIP kiểm đích giả lập thấy client-a dưới IP WAN của server.
func checkSourceIP(t *testing.T) {
	t.Helper()
	switch got := probeSourceIP(t); got {
	case serverWANIP:
		t.Logf("IP nguồn đích thấy: %s (IP WAN của server), đúng NAT", got)
	case clientAStaticIP:
		t.Fatalf("đích thấy IP ảo %s của client: NAT không masquerade", got)
	default:
		t.Fatalf("IP nguồn đích thấy là %q, muốn %s", got, serverWANIP)
	}
}
