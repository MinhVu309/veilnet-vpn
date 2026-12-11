//go:build e2e && linux

package e2e

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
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
	nsClientB = "client-b"

	// clientAStaticIP: client-a nhận IP tĩnh qua --peers, client-b nhận IP động.
	clientAStaticIP = "10.8.0.10"

	readyTimeout = 30 * time.Second // đủ cho vài lần thử lại handshake

	// pingPattern là 16 byte ping -p lặp lại trong payload ICMP. Kiểm gói
	// UDP trên dây không chứa chuỗi này (đã mã hóa), còn TUN server thì có.
	pingPattern = "VeilNetE2E-plain"
)

// genKeyFile sinh cặp khóa X25519, ghi khóa riêng base64 vào dir/name quyền
// 0600 và trả cặp khóa. Không log khóa riêng.
func genKeyFile(t *testing.T, dir, name string) (crypto.KeyPair, string) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp, writeFile(t, dir, name, crypto.EncodeKey(kp.Private)+"\n")
}

// encryptedServerConfig sinh server.yaml cho chế độ mã hóa với file khóa thật.
// db không được mở vì chạy kèm --peers (thiết bị đọc từ file, không ghi lịch sử).
func encryptedServerConfig(t *testing.T, dir, keyFile string) string {
	t.Helper()
	return writeFile(t, dir, "server-enc.yaml", fmt.Sprintf(`listen: 0.0.0.0:%s
privateKeyFile: %s
tun: { name: %s, mtu: 1400 }
network: 10.8.0.0/24
dns: 1.1.1.1
db: %s
`, listenPort, keyFile, tunName, filepath.Join(dir, "veilnet.db.unused")))
}

// startTestClient chạy client test mã hóa (TestHelperEncryptedClient) trong
// netns ns. extraEnv dạng "KEY=giá trị" bật tùy chọn kiểm thử (rekey, roaming...).
func startTestClient(t *testing.T, self, ns, keyFile string, serverPub [32]byte, extraEnv ...string) *proc {
	t.Helper()
	argv := []string{"env",
		envHelper + "=client",
		envKeyFile + "=" + keyFile,
		envServerPub + "=" + crypto.EncodeKey(serverPub),
		envEndpoint + "=" + serverWANIP + ":" + listenPort}
	argv = append(argv, extraEnv...)
	argv = append(argv, self, "-test.run=^"+helperTestName+"$", "-test.count=1", "-test.v")
	return startInNetns(t, ns, "client test ("+ns+")", argv...)
}

// waitReady chờ client in readyMarker và trả IP ảo nó nhận được.
func waitReady(t *testing.T, p *proc) netip.Addr {
	t.Helper()
	deadline := time.Now().Add(readyTimeout)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(p.out.String(), "\n") {
			rest, ok := strings.CutPrefix(strings.TrimSpace(line), readyMarker+" ip=")
			if !ok {
				continue
			}
			ip, err := netip.ParseAddr(rest)
			if err != nil {
				t.Fatalf("%s: dòng sẵn sàng sai %q: %v", p.name, line, err)
			}
			return ip
		}
		if p.exited() {
			t.Fatalf("%s thoát sớm: %v\n%s", p.name, p.err, p.out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("hết %v chờ %s handshake\n%s", readyTimeout, p.name, p.out.String())
	return netip.Addr{}
}

// ping chạy ping trong netns ns tới dst, fail nếu không đủ reply.
func ping(t *testing.T, ns string, dst netip.Addr, extra ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	argv := append([]string{"ping", "-n", "-c", "3", "-w", "10"}, extra...)
	out, err := runInNetns(ctx, ns, append(argv, dst.String())...)
	if err != nil {
		t.Fatalf("ping %s từ %s qua tunnel thất bại: %v\n%s", dst, ns, err, out)
	}
	t.Logf("ping %s từ %s:\n%s", dst, ns, out)
}

// TestEncryptedTwoClients là mốc M2 chạy tự động: server chế độ mã hóa trong
// netns server (khóa sinh trong test, --peers liệt kê 2 client), hai client
// test handshake từ client-a và client-b (sau NAT), rồi ping 10.8.0.1 và ping
// chéo qua IP ảo. Subtest wire kiểm payload ping không lộ trên dây.
func TestEncryptedTwoClients(t *testing.T) {
	requireLab(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("không tìm thấy binary test để chạy client con: %v", err)
	}
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root) // đăng ký dọn lab trước, nên lab bị xóa SAU khi tiến trình đã dừng
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	keyB, keyFileB := genKeyFile(t, dir, "client-b.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("# id publicKey [IP tĩnh]\nclient-a %s %s\nclient-b %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP, crypto.EncodeKey(keyB.Public)))

	srv := startInNetns(t, nsServer, "veilnet-server (mã hóa)",
		bin.server, "-c", encryptedServerConfig(t, dir, srvKeyFile), "--peers", peers, "-v")
	waitLink(t, srv, nsServer, tunName)

	cliA := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
	ipA := waitReady(t, cliA)
	cliB := startTestClient(t, self, nsClientB, keyFileB, srvKey.Public)
	ipB := waitReady(t, cliB)
	t.Logf("client-a = %s, client-b = %s", ipA, ipB)
	if ipA.String() != clientAStaticIP {
		t.Errorf("client-a nhận %s, muốn IP tĩnh %s", ipA, clientAStaticIP)
	}
	if ipB == ipA || !netip.MustParsePrefix("10.8.0.0/24").Contains(ipB) || ipB.String() == serverVIP {
		t.Fatalf("client-b nhận IP động không hợp lệ %s", ipB)
	}

	srvVIP := netip.MustParseAddr(serverVIP)
	t.Run("ping server", func(t *testing.T) {
		ping(t, nsClientA, srvVIP)
		ping(t, nsClientB, srvVIP)
	})
	t.Run("ping chéo", func(t *testing.T) {
		ping(t, nsClientA, ipB)
		ping(t, nsClientB, ipA)
	})
	t.Run("payload không lộ trên dây", func(t *testing.T) {
		checkWireEncrypted(t, ipB)
	})

	if srv.exited() {
		t.Fatalf("server thoát giữa chừng: %v", srv.err)
	}
}

// checkWireEncrypted bắt gói bằng tcpdump trong netns server: trên eth0 (UDP
// 51900, gói đã mã hóa) và trên TUN veilnet0 (gói IP đã giải mã, đối chứng),
// trong lúc client-a ping 10.8.0.1 và ping peer với payload pingPattern.
// Gói client↔client được server chuyển thẳng giữa hai phiên, không qua TUN,
// nên đối chứng dựa vào ping 10.8.0.1. Payload phải thấy trên TUN nhưng không
// thấy trên dây.
func checkWireEncrypted(t *testing.T, peer netip.Addr) {
	if _, err := exec.LookPath("tcpdump"); err != nil {
		t.Skip("thiếu tcpdump: bỏ qua kiểm gói trên dây (apt install tcpdump)")
	}
	wire := startCapture(t, "eth0", "udp port "+listenPort)
	plain := startCapture(t, tunName, "icmp")

	patHex := hex.EncodeToString([]byte(pingPattern))
	ping(t, nsClientA, netip.MustParseAddr(serverVIP), "-p", patHex)
	ping(t, nsClientA, peer, "-p", patHex)
	time.Sleep(300 * time.Millisecond) // để tcpdump kịp ghi gói cuối

	wireCap := wire.finish(t)
	plainCap := plain.finish(t)
	pat := []byte(pingPattern)

	nWire, err := countPcap(wireCap)
	if err != nil {
		t.Fatalf("pcap eth0: %v", err)
	}
	// Tối thiểu: 3 ping server (6 gói) + 3 ping peer (mỗi lượt 4 gói qua eth0 server).
	if nWire < 18 {
		t.Fatalf("eth0 chỉ bắt được %d gói UDP, muốn ≥ 18", nWire)
	}
	if !bytes.Contains(plainCap, pat) {
		t.Fatalf("đối chứng hỏng: TUN server không thấy payload ping (%d byte pcap)", len(plainCap))
	}
	if bytes.Contains(wireCap, pat) {
		t.Fatalf("payload ping lộ nguyên văn trong %d gói UDP trên eth0: tunnel không mã hóa", nWire)
	}
	t.Logf("eth0: %d gói UDP không chứa payload; TUN server thấy payload (đối chứng)", nWire)
}

// capture là một tiến trình tcpdump ghi pcap ra stdout.
type capture struct {
	iface string
	cmd   *exec.Cmd
	pcap  *syncBuffer
	log   *syncBuffer
	done  chan error
}

// startCapture chạy tcpdump trong netns server trên iface, chờ nó báo
// "listening on" rồi trả về.
func startCapture(t *testing.T, iface, filter string) *capture {
	t.Helper()
	c := &capture{iface: iface, pcap: &syncBuffer{}, log: &syncBuffer{}, done: make(chan error, 1)}
	// -U: ghi từng gói ngay; -w -: pcap ra stdout, tránh AppArmor chặn ghi file.
	// --immediate-mode: không để libpcap gom gói theo khối (~1 s); nếu không,
	// khối cuối bị bỏ khi tcpdump nhận SIGINT và test đếm thiếu gói.
	c.cmd = exec.Command("ip", "netns", "exec", nsServer, // #nosec G204 -- đối số cố định.
		"tcpdump", "-n", "-U", "--immediate-mode", "-i", iface, "-w", "-", filter)
	c.cmd.Stdout = c.pcap
	c.cmd.Stderr = c.log
	if err := c.cmd.Start(); err != nil {
		t.Fatalf("chạy tcpdump %s: %v", iface, err)
	}
	go func() { c.done <- c.cmd.Wait() }()
	t.Cleanup(func() { _ = c.stop() })

	deadline := time.Now().Add(startTimeout)
	for !strings.Contains(c.log.String(), "listening on") {
		select {
		case err := <-c.done:
			c.done <- err
			t.Fatalf("tcpdump %s thoát sớm: %v\n%s", iface, err, c.log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("hết %v chờ tcpdump %s\n%s", startTimeout, iface, c.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return c
}

// stop gửi SIGINT (tcpdump xả bộ đệm rồi thoát), quá hạn thì SIGKILL.
func (c *capture) stop() error {
	select {
	case err := <-c.done: // đã thoát: trả lại lỗi cho lần gọi sau
		c.done <- err
		return err
	default:
	}
	_ = c.cmd.Process.Signal(os.Interrupt)
	select {
	case err := <-c.done:
		c.done <- err
		return err
	case <-time.After(stopTimeout):
		_ = c.cmd.Process.Kill()
		err := <-c.done
		c.done <- err
		return fmt.Errorf("tcpdump %s không dừng sau SIGINT: %w", c.iface, err)
	}
}

// finish dừng tcpdump và trả nội dung pcap.
func (c *capture) finish(t *testing.T) []byte {
	t.Helper()
	if err := c.stop(); err != nil {
		t.Logf("tcpdump %s: %v\n%s", c.iface, err, c.log.String())
	}
	return []byte(c.pcap.String())
}

// countPcap đếm số bản ghi trong file pcap cổ điển (không phải pcapng).
func countPcap(b []byte) (int, error) {
	const globalHdr, recHdr = 24, 16
	if len(b) < globalHdr {
		return 0, fmt.Errorf("pcap quá ngắn: %d byte", len(b))
	}
	var bo binary.ByteOrder
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		return 0, errors.New("không phải pcap cổ điển")
	}
	n := 0
	for off := globalHdr; off < len(b); n++ {
		if off+recHdr > len(b) {
			return n, errors.New("bản ghi pcap bị cắt")
		}
		off += recHdr + int(bo.Uint32(b[off+8:off+12]))
	}
	return n, nil
}
