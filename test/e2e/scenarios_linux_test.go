//go:build e2e && linux

package e2e

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

// Kịch bản M3 của VU-12: kick/disable, rekey, roaming.

const (
	// kickDeadline: "client mất kết nối trong ≤ 2 s" (VU-11).
	kickDeadline = 2 * time.Second
	// rekeyEvery thay REKEY_AFTER_TIME 120 s để test chạy trong vài giây.
	rekeyEvery = 2 * time.Second
	// clientARoamIP là IP thứ hai test gắn vào eth0 của client-a (cùng subnet
	// 192.168.101.0/24 của lab nên NAT và route sẵn có vẫn dùng được, không sửa lab/).
	clientARoamIP = "192.168.101.3"
	// roamDeadline: từ lúc đổi socket tới khi ping lại được.
	roamDeadline = 5 * time.Second
)

// cmdSeq đánh số lệnh gửi server điều khiển để tách phản hồi trong log.
var cmdSeq atomic.Int64

// testBinary trả đường dẫn binary test, dùng để chạy client/server con.
func testBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("không tìm thấy binary test để chạy tiến trình con: %v", err)
	}
	return self
}

// startControlServer chạy server điều khiển (TestHelperControlServer) trong
// netns server và chờ TUN của nó lên.
func startControlServer(t *testing.T, self, keyFile, peers string) *proc {
	t.Helper()
	p := startInNetnsStdin(t, nsServer, "server điều khiển", "env",
		envHelper+"=server", envKeyFile+"="+keyFile, envPeersFile+"="+peers,
		self, "-test.run=^"+helperServerTestName+"$", "-test.count=1", "-test.v")
	waitLink(t, p, nsServer, tunName)
	return p
}

// serverCmd gửi một lệnh cho server điều khiển, chờ ACK không lỗi và trả các
// dòng VEILNET_E2E_SESSION của lệnh đó.
func serverCmd(t *testing.T, p *proc, cmd string) []string {
	t.Helper()
	seq := strconv.FormatInt(cmdSeq.Add(1), 10)
	if _, err := fmt.Fprintf(p.stdin, "%s %s\n", seq, cmd); err != nil {
		t.Fatalf("gửi lệnh %q: %v", cmd, err)
	}
	sessPrefix, ackPrefix := sessionMarker+" seq="+seq+" ", ackMarker+" seq="+seq+" "
	deadline := time.Now().Add(startTimeout)
	for {
		var sessions []string
		for _, line := range strings.Split(p.out.String(), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, sessPrefix):
				sessions = append(sessions, line)
			case strings.HasPrefix(line, ackPrefix):
				if line != ackPrefix+"err=<nil>" {
					t.Fatalf("lệnh %q lỗi: %s", cmd, line)
				}
				return sessions
			}
		}
		if p.exited() {
			t.Fatalf("%s thoát khi chờ lệnh %q: %v\n%s", p.name, cmd, p.err, p.out.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("hết %v chờ phản hồi lệnh %q\n%s", startTimeout, cmd, p.out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// sessionEndpoint trả endpoint server đang dùng cho device ("" nếu không có phiên).
func sessionEndpoint(t *testing.T, srv *proc, device string) string {
	t.Helper()
	for _, line := range serverCmd(t, srv, "sessions") {
		if !strings.Contains(line, " device="+device+" ") {
			continue
		}
		_, ep, _ := strings.Cut(line, " endpoint=")
		return ep
	}
	return ""
}

// waitExit chờ tiến trình p thoát trong within, trả thời gian đã chờ.
func waitExit(t *testing.T, p *proc, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-p.done:
		return time.Since(start)
	case <-time.After(within):
		t.Fatalf("%s chưa thoát sau %v\n%s", p.name, within, p.out.String())
		return 0
	}
}

// waitMarker chờ p in dòng bắt đầu bằng marker.
func waitMarker(t *testing.T, p *proc, marker string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for countMarker(p, marker) == 0 {
		if p.exited() {
			t.Fatalf("%s thoát khi chờ %s: %v\n%s", p.name, marker, p.err, p.out.String())
		}
		if time.Now().After(deadline) {
			t.Fatalf("hết %v chờ %s từ %s\n%s", within, marker, p.name, p.out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// countMarker đếm số dòng log của p bắt đầu bằng marker.
func countMarker(p *proc, marker string) int {
	n := 0
	for _, line := range strings.Split(p.out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), marker+" ") {
			n++
		}
	}
	return n
}

var pingSummary = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)

// pingStats chạy ping trong netns ns và trả số gói gửi/nhận. Không fail khi
// ping trả mã khác 0 (mất gói), để người gọi tự quyết ngưỡng.
func pingStats(t *testing.T, ns string, dst netip.Addr, args ...string) (sent, recv int, out string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	argv := append(append([]string{"ping", "-n"}, args...), dst.String())
	out, _ = runInNetns(ctx, ns, argv...)
	m := pingSummary.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("không đọc được thống kê ping:\n%s", out)
	}
	sent, _ = strconv.Atoi(m[1])
	recv, _ = strconv.Atoi(m[2])
	return sent, recv, out
}

// TestKick: server hủy phiên bằng Core.Kick, client nhận DISCONNECT và mất
// kết nối trong ≤ 2 s, rồi kết nối lại được; Core.DisableDevice cũng cắt
// trong ≤ 2 s và mọi handshake sau đó bị từ chối.
//
// Server là server điều khiển (server_helper_linux_test.go) vì binary thật
// chưa có admin API (TR-08) để kick từ ngoài; code Kick/DisableDevice/gửi
// DISCONNECT được gọi là code thật của internal/server.
func TestKick(t *testing.T) {
	requireLab(t)
	self := testBinary(t)
	root := repoRoot(t)
	setupLab(t, root)
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("client-a %s %s\n", crypto.EncodeKey(keyA.Public), clientAStaticIP))
	srv := startControlServer(t, self, srvKeyFile, peers)
	srvVIP := netip.MustParseAddr(serverVIP)

	// 1. Kick: client mất kết nối ≤ 2 s.
	cli := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
	waitReady(t, cli)
	ping(t, nsClientA, srvVIP)
	start := time.Now()
	serverCmd(t, srv, "kick client-a")
	waitExit(t, cli, kickDeadline-time.Since(start)) // tính cả thời gian chờ ACK
	t.Logf("kick: client thoát sau %v", time.Since(start))
	if !strings.Contains(cli.out.String(), "DISCONNECT") {
		t.Fatalf("client thoát nhưng không phải do DISCONNECT:\n%s", cli.out.String())
	}
	if ep := sessionEndpoint(t, srv, "client-a"); ep != "" {
		t.Fatalf("server còn phiên client-a (endpoint %s) sau kick", ep)
	}

	// 2. Kick không chặn thiết bị: kết nối lại được.
	cli2 := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
	waitReady(t, cli2)
	ping(t, nsClientA, srvVIP)

	// 3. Disable: cắt ≤ 2 s.
	start = time.Now()
	serverCmd(t, srv, "disable client-a")
	waitExit(t, cli2, kickDeadline-time.Since(start))
	t.Logf("disable: client thoát sau %v", time.Since(start))
	if !strings.Contains(cli2.out.String(), "DISCONNECT") {
		t.Fatalf("client thoát nhưng không phải do DISCONNECT:\n%s", cli2.out.String())
	}

	// 4. Sau disable, handshake bị từ chối: client hết 2 lần thử thì bỏ cuộc.
	cli3 := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public, envHsTries+"=2")
	waitExit(t, cli3, 2*handshakeRetry+startTimeout)
	if countMarker(cli3, readyMarker) != 0 {
		t.Fatalf("thiết bị đã bị khóa vẫn handshake được:\n%s", cli3.out.String())
	}
	if !strings.Contains(cli3.out.String(), "handshake thất bại") {
		t.Fatalf("client không thoát vì handshake bị từ chối:\n%s", cli3.out.String())
	}
	if srv.exited() {
		t.Fatalf("server thoát giữa chừng: %v", srv.err)
	}
}

// TestRekey: client rekey mỗi 2 s (thay REKEY_AFTER_TIME) trong lúc ping liên
// tục tới server thật (bin/veilnet-server); mất tối đa 1 gói và sau đó vẫn ping
// được. Server không cần cấu hình gì thêm vì chỉ client khởi tạo rekey.
func TestRekey(t *testing.T) {
	requireLab(t)
	self := testBinary(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root)
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("client-a %s\n", crypto.EncodeKey(keyA.Public)))
	srv := startInNetns(t, nsServer, "veilnet-server (mã hóa)",
		bin.server, "-c", encryptedServerConfig(t, dir, srvKeyFile), "--peers", peers, "-v")
	waitLink(t, srv, nsServer, tunName)

	cli := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public, envRekeyEvery+"="+rekeyEvery.String())
	waitReady(t, cli)
	srvVIP := netip.MustParseAddr(serverVIP)

	// 50 gói cách 0,2 s ≈ 10 s, phủ khoảng 5 lần rekey.
	sent, recv, out := pingStats(t, nsClientA, srvVIP, "-i", "0.2", "-c", "50", "-w", "20")
	rekeys := countMarker(cli, rekeyedMarker)
	t.Logf("ping trong lúc rekey: gửi %d, nhận %d, rekey %d lần\n%s", sent, recv, rekeys, out)
	if recv == 0 || sent-recv > 1 {
		t.Fatalf("mất %d/%d gói khi rekey, cho phép ≤ 1", sent-recv, sent)
	}
	if rekeys < 3 {
		t.Fatalf("client chỉ rekey %d lần trong lúc ping, muốn ≥ 3", rekeys)
	}
	ping(t, nsClientA, srvVIP) // sau rekey vẫn ping được
	if cli.exited() || srv.exited() {
		t.Fatalf("tiến trình thoát giữa chừng: client %v, server %v", cli.err, srv.err)
	}
}

// TestRoaming: client-a đổi IP nguồn (socket UDP mới từ IP thứ hai trên eth0,
// cổng khác, giữ khóa phiên) giữa chừng; ping tiếp được trong ≤ 5 s và server
// đã chuyển sang endpoint mới (đọc qua Core.ListSessions của server điều khiển).
// Hai IP cùng sau NAT của lab nên endpoint mới khác ở cổng nguồn.
func TestRoaming(t *testing.T) {
	requireLab(t)
	self := testBinary(t)
	root := repoRoot(t)
	setupLab(t, root)
	dir := t.TempDir()

	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	if out, err := runInNetns(ctx, nsClientA, "ip", "addr", "add", clientARoamIP+"/24", "dev", "eth0"); err != nil {
		t.Fatalf("gắn IP thứ hai cho client-a: %v\n%s", err, out)
	}

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("client-a %s %s\n", crypto.EncodeKey(keyA.Public), clientAStaticIP))
	srv := startControlServer(t, self, srvKeyFile, peers)
	srvVIP := netip.MustParseAddr(serverVIP)

	cli := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public, envRoamAddr+"="+clientARoamIP)
	waitReady(t, cli)
	ping(t, nsClientA, srvVIP)
	before := sessionEndpoint(t, srv, "client-a")
	if before == "" {
		t.Fatal("server không có phiên client-a trước khi roaming")
	}

	start := time.Now()
	if err := cli.cmd.Process.Signal(syscall.SIGUSR2); err != nil {
		t.Fatalf("gửi SIGUSR2 cho client: %v", err)
	}
	waitMarker(t, cli, roamedMarker, roamDeadline)
	sent, recv, out := pingStats(t, nsClientA, srvVIP, "-c", "3", "-w", strconv.Itoa(int(roamDeadline/time.Second)))
	elapsed := time.Since(start)
	t.Logf("roaming: ping lại sau đổi socket: gửi %d, nhận %d trong %v\n%s", sent, recv, elapsed, out)
	if recv == 0 {
		t.Fatalf("không ping được sau roaming trong %v", roamDeadline)
	}

	after := sessionEndpoint(t, srv, "client-a")
	t.Logf("endpoint server dùng cho client-a: %s → %s", before, after)
	if after == "" || after == before {
		t.Fatalf("server chưa đổi endpoint sau roaming: trước %q, sau %q", before, after)
	}
	if cli.exited() || srv.exited() {
		t.Fatalf("tiến trình thoát giữa chừng: client %v, server %v", cli.err, srv.err)
	}
}
