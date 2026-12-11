//go:build e2e && linux

package e2e

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

const (
	floodRate        = 10000 // INIT mỗi giây
	floodSrcIP       = "203.0.113.99"
	floodWarmup      = 1 * time.Second
	floodMaxDuration = 60 * time.Second // chặn an toàn, flood không chạy mãi
	floodMinRatio    = 0.5              // tốc độ thực tế phải đạt ≥ 50% mục tiêu
	floodPacketCount = 256
)

// floodResult là kết quả của goroutine bắn INIT.
type floodResult struct {
	sent     int
	sendErrs int
	duration time.Duration
	err      error // lỗi mở socket, nếu có
}

// TestInitFlood là nghiệm thu VI-08 phía server: một IP khác bắn ~10.000
// HANDSHAKE_INIT/giây vào server trong lúc client thật handshake và ping.
//
// IP nguồn giả 203.0.113.99 được gắn vào vn-srv-h của host. client-a và
// client-b đều bị NAT thành 203.0.113.1, nên kẻ tấn công phải có IP nguồn
// khác thì mới kiểm được giới hạn theo IP không chặn nhầm client thật; gói
// từ host không bị masquerade. Các INIT có mac1 hợp lệ (khóa kẻ tấn công
// không có trong peers) nên đi qua bước kiểm mac1 và chạm đúng InitLimiter,
// sát tấn công thật hơn gói rác.
//
// Kiểm: client thật (IP nguồn 203.0.113.1) vẫn handshake và ping được khi
// flood đang chạy, flood thật sự đạt tải yêu cầu, và server không sập.
func TestInitFlood(t *testing.T) {
	requireLab(t)
	self := testBinary(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root) // đăng ký dọn lab trước, nên lab bị xóa SAU khi tiến trình đã dừng
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	keyA, keyFileA := genKeyFile(t, dir, "client-a.key")
	peers := writeFile(t, dir, "peers.txt", fmt.Sprintf("# id publicKey [IP tĩnh]\nclient-a %s %s\n",
		crypto.EncodeKey(keyA.Public), clientAStaticIP))

	// Không truyền -v: router log debug mỗi gói bị bỏ, flood sẽ sinh hàng chục
	// nghìn dòng log in ra lúc cleanup.
	srv := startInNetns(t, nsServer, "veilnet-server (mã hóa)",
		bin.server, "-c", encryptedServerConfig(t, dir, srvKeyFile), "--peers", peers)
	waitLink(t, srv, nsServer, tunName)

	if out, err := exec.Command("ip", "addr", "add", floodSrcIP+"/32", "dev", "vn-srv-h").CombinedOutput(); err != nil { // #nosec G204 -- đối số cố định.
		t.Fatalf("gắn IP nguồn giả %s vào vn-srv-h: %v\n%s", floodSrcIP, err, out)
	}
	t.Cleanup(func() {
		// Lab down cũng xóa veth, nên bỏ qua lỗi.
		_ = exec.Command("ip", "addr", "del", floodSrcIP+"/32", "dev", "vn-srv-h").Run() // #nosec G204 -- đối số cố định.
	})

	pkts := buildFloodPackets(t, srvKey.Public)

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan floodResult, 1)
	go func() { result <- runFlood(ctx, pkts) }()
	collected := false
	t.Cleanup(func() {
		cancel()
		if !collected {
			<-result // chờ goroutine thoát, không rò
		}
	})

	time.Sleep(floodWarmup)
	t0 := time.Now()
	cliA := startTestClient(t, self, nsClientA, keyFileA, srvKey.Public)
	ipA := waitReady(t, cliA)
	hsDur := time.Since(t0)
	t.Logf("client-a handshake xong sau %v dưới flood %d INIT/s", hsDur, floodRate)
	if ipA.String() != clientAStaticIP {
		t.Errorf("client-a nhận %s, muốn IP tĩnh %s", ipA, clientAStaticIP)
	}
	ping(t, nsClientA, netip.MustParseAddr(serverVIP))

	// Flood phải còn chạy sau ping, nếu không handshake/ping không diễn ra dưới tải.
	select {
	case r := <-result:
		collected = true
		t.Fatalf("flood đã dừng sau %v (gửi %d, lỗi mở socket: %v) trước khi ping xong: handshake/ping không diễn ra dưới tải",
			r.duration.Round(time.Millisecond), r.sent, r.err)
	default:
	}
	cancel()
	r := <-result
	collected = true
	rate := float64(r.sent) / r.duration.Seconds()
	t.Logf("đã gửi %d INIT trong %v (%.0f INIT/s), lỗi gửi %d", r.sent, r.duration.Round(time.Millisecond), rate, r.sendErrs)
	if rate < floodRate*floodMinRatio {
		t.Errorf("tốc độ flood %.0f INIT/s < %.0f (%.0f%% mục tiêu %d): kịch bản không đủ tải",
			rate, floodRate*floodMinRatio, floodMinRatio*100, floodRate)
	}

	if srv.exited() {
		t.Fatalf("server thoát giữa chừng: %v", srv.err)
	}
}

// buildFloodPackets tạo sẵn floodPacketCount gói INIT có mac1 hợp lệ từ một
// khóa kẻ tấn công không có trong peers.
func buildFloodPackets(t *testing.T, serverPub [32]byte) [][]byte {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("sinh khóa kẻ tấn công: %v", err)
	}
	ini := crypto.NewInitiator(kp, serverPub)
	pkts := make([][]byte, 0, floodPacketCount)
	for i := 0; i < floodPacketCount; i++ {
		m, err := ini.CreateInit(uint32(i+1), time.Now())
		if err != nil {
			t.Fatalf("tạo INIT %d: %v", i, err)
		}
		pkts = append(pkts, protocol.Encode(m))
	}
	return pkts
}

// runFlood bắn INIT từ floodSrcIP tới server theo nhịp floodRate/giây cho tới
// khi ctx bị hủy hoặc quá floodMaxDuration. Lỗi gửi chỉ được đếm.
func runFlood(ctx context.Context, pkts [][]byte) floodResult {
	start := time.Now()
	var res floodResult
	finish := func() floodResult {
		res.duration = time.Since(start)
		return res
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(serverWANIP, listenPort))
	if err != nil {
		res.err = err
		return finish()
	}
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(floodSrcIP)}, raddr)
	if err != nil {
		res.err = fmt.Errorf("mở UDP từ %s: %w", floodSrcIP, err)
		return finish()
	}
	defer func() { _ = conn.Close() }()

	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return finish()
		case <-tick.C:
		}
		elapsed := time.Since(start)
		if elapsed > floodMaxDuration {
			return finish()
		}
		// Gửi bù cho đủ số gói theo thời gian đã trôi qua.
		target := int(float64(floodRate) * elapsed.Seconds())
		for res.sent+res.sendErrs < target {
			if _, err := conn.Write(pkts[(res.sent+res.sendErrs)%len(pkts)]); err != nil {
				res.sendErrs++
				continue
			}
			res.sent++
		}
	}
}
