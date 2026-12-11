//go:build e2e && linux

package e2e

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/ipam"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// Server test có cổng điều khiển, dùng cho TestKick và TestRoaming.
//
// Vì sao không dùng bin/veilnet-server: tiến trình server thật chưa có đường
// gọi Core.Kick/DisableDevice/ListSessions từ ngoài (admin API TR-08 chưa nối
// vào cmd/veilnet-server), và VU-12 không được sửa cmd/ hay internal/. Nên
// test dựng lại đúng chuỗi Manager → CryptoHandshaker → Router như
// cmd/veilnet-server/encrypted.go (serveEncrypted) trong một tiến trình con
// chạy chính binary test (VEILNET_E2E_HELPER=server), và nhận lệnh qua stdin:
//
//	<seq> kick <device>      → Core.Kick (gửi DISCONNECT rồi hủy phiên)
//	<seq> disable <device>   → Core.DisableDevice (hủy phiên + chặn handshake sau)
//	<seq> sessions           → Core.ListSessions, mỗi phiên một dòng
//
// Mỗi lệnh trả các dòng `VEILNET_E2E_SESSION seq=<seq> ...` (nếu có) rồi
// `VEILNET_E2E_ACK seq=<seq> err=<lỗi|nil>`. Code định tuyến, handshake, gửi
// DISCONNECT, roaming là code thật trong internal/server; chỉ phần đọc
// server.yaml/--peers của cmd/ là không được kiểm ở đây (TestEncryptedTwoClients
// và TestRekey vẫn chạy binary thật). Khi admin API vào main, nên chuyển
// TestKick sang gọi HTTP vào binary thật.

const (
	helperServerTestName = "TestHelperControlServer"
	envPeersFile         = "VEILNET_E2E_PEERS" // file `<id> <publicKey> [IP tĩnh]` như --peers

	ackMarker     = "VEILNET_E2E_ACK"
	sessionMarker = "VEILNET_E2E_SESSION"
)

// TestHelperControlServer không phải test thật: nó là thân tiến trình server
// con. Chạy trực tiếp (không có VEILNET_E2E_HELPER) thì bỏ qua.
func TestHelperControlServer(t *testing.T) {
	if os.Getenv(envHelper) != "server" {
		t.Skip("chỉ chạy như tiến trình server con của TestKick/TestRoaming")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runControlServer(ctx, os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

// loadPeerFile đọc danh sách thiết bị cùng định dạng cờ --peers của server.
func loadPeerFile(path string) (server.DeviceLookup, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- file do test tự sinh.
	if err != nil {
		return nil, fmt.Errorf("đọc peers: %w", err)
	}
	devices := map[[32]byte]server.DeviceInfo{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 2 || len(f) > 3 {
			return nil, fmt.Errorf("peers: dòng sai %q", line)
		}
		pub, err := crypto.ParseKey(f[1])
		if err != nil {
			return nil, fmt.Errorf("peers %s: %w", f[0], err)
		}
		d := server.DeviceInfo{ID: f[0], Enabled: true}
		if len(f) == 3 {
			if d.StaticIP, err = netip.ParseAddr(f[2]); err != nil {
				return nil, fmt.Errorf("peers %s: %w", f[0], err)
			}
		}
		devices[pub] = d
	}
	return func(_ context.Context, pub [32]byte) (server.DeviceInfo, error) {
		if d, ok := devices[pub]; ok {
			return d, nil
		}
		return server.DeviceInfo{}, server.ErrDeviceNotFound
	}, nil
}

// runControlServer dựng server mã hóa như serveEncrypted (không InitLimiter,
// không store) và chạy vòng lệnh stdin song song tới khi ctx hủy.
func runControlServer(ctx context.Context, stdin *os.File, out io.Writer) error {
	local, err := loadPrivateKey(os.Getenv(envKeyFile))
	if err != nil {
		return err
	}
	lookup, err := loadPeerFile(os.Getenv(envPeersFile))
	if err != nil {
		return err
	}
	network := netip.MustParsePrefix("10.8.0.0/24")
	srvPrefix := netip.PrefixFrom(netip.MustParseAddr(serverVIP), network.Bits())
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	pool, err := ipam.NewPool(network)
	if err != nil {
		return err
	}
	mgr := server.NewManager(pool, nil, log)
	hs, err := server.NewCryptoHandshaker(local, lookup, mgr, nil, server.TunnelParams{
		Network: network, MTU: 1400, KeepaliveSeconds: 15,
	})
	if err != nil {
		return err
	}
	dev, err := tun.OpenIPv4(tunName, 1400, srvPrefix)
	if err != nil {
		return fmt.Errorf("mở TUN: %w", err)
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:"+listenPort)))
	if err != nil {
		return errors.Join(fmt.Errorf("mở UDP: %w", err), dev.Close())
	}
	r, err := server.NewRouter(conn, dev, mgr, hs, network, log)
	if err != nil {
		return errors.Join(err, conn.Close(), dev.Close())
	}

	ctlDone := make(chan struct{})
	go func() { defer close(ctlDone); controlLoop(stdin, out, mgr) }()
	err = r.Run(ctx)
	// stdin là pipe (poller của Go), đóng nó gỡ Scanner đang chặn: không rò goroutine.
	_ = stdin.Close()
	select {
	case <-ctlDone:
	case <-time.After(stopTimeout):
	}
	return err
}

// controlLoop đọc lệnh từ stdin tới EOF và gọi server.Core.
func controlLoop(in io.Reader, out io.Writer, core server.Core) {
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		seq, cmd := f[0], f[1]
		arg := ""
		if len(f) > 2 {
			arg = f[2]
		}
		var err error
		switch cmd {
		case "kick":
			err = core.Kick(arg, "")
		case "disable":
			err = core.DisableDevice(arg)
		case "sessions":
			for _, s := range core.ListSessions() {
				_, _ = fmt.Fprintf(out, "%s seq=%s device=%s ip=%s endpoint=%s\n",
					sessionMarker, seq, s.DeviceID, s.VirtualIP, s.Endpoint)
			}
		default:
			err = fmt.Errorf("lệnh lạ %q", cmd)
		}
		_, _ = fmt.Fprintf(out, "%s seq=%s err=%v\n", ackMarker, seq, err)
	}
}
