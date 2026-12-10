//go:build e2e && linux

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// Client test mã hóa tối giản, dùng tới khi client thật (VH-04) vào main.
// Nó chạy chính binary test như tiến trình con trong netns client
// (`ip netns exec client-a env VEILNET_E2E_HELPER=client <test binary>
// -test.run=^TestHelperEncryptedClient$`), vì goroutine Go không đổi netns an
// toàn được trong cùng tiến trình.

// Biến môi trường truyền cấu hình cho tiến trình client con. Khóa riêng chỉ
// truyền qua đường dẫn file 0600, không qua env hay đối số.
const (
	envHelper    = "VEILNET_E2E_HELPER"
	envKeyFile   = "VEILNET_E2E_KEY_FILE"
	envServerPub = "VEILNET_E2E_SERVER_PUB"
	envEndpoint  = "VEILNET_E2E_ENDPOINT"

	// readyMarker được client in ra stdout sau khi handshake xong, mở TUN và
	// gửi DATA rỗng xác nhận khóa: `VEILNET_E2E_READY ip=10.8.0.x`.
	readyMarker = "VEILNET_E2E_READY"

	helperTestName   = "TestHelperEncryptedClient"
	handshakeRetry   = 2 * time.Second // ngắn hơn HANDSHAKE_RETRY 5 s cho test nhanh
	handshakeTries   = 10
	maxPacket        = 65535
	ctrlPrefix       = 0x00 // plaintext DATA bắt đầu bằng 0x00 = điều khiển
	ctrlDisconnect   = 0x01
	defaultKeepalive = 15 * time.Second
)

// TestHelperEncryptedClient không phải test thật: nó là thân tiến trình client
// con. Chạy trực tiếp (không có VEILNET_E2E_HELPER) thì bỏ qua.
func TestHelperEncryptedClient(t *testing.T) {
	if os.Getenv(envHelper) != "client" {
		t.Skip("chỉ chạy như tiến trình client con của TestEncryptedTwoClients")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runTestClient(ctx, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

// loadPrivateKey đọc khóa riêng base64 từ file và suy ra khóa công khai.
func loadPrivateKey(path string) (crypto.KeyPair, error) {
	var kp crypto.KeyPair
	b, err := os.ReadFile(path) // #nosec G304 G703 -- file khóa do test tự sinh.
	if err != nil {
		return kp, fmt.Errorf("đọc khóa riêng: %w", err)
	}
	if kp.Private, err = crypto.ParseKey(strings.TrimSpace(string(b))); err != nil {
		return kp, fmt.Errorf("khóa riêng: %w", err)
	}
	if kp.Public, err = crypto.PublicKeyFromPrivate(kp.Private); err != nil {
		return kp, fmt.Errorf("khóa công khai: %w", err)
	}
	return kp, nil
}

// session là trạng thái client sau handshake.
type session struct {
	localIdx uint32 // receiver_idx server dùng khi gửi DATA cho mình
	peerIdx  uint32 // receiver_idx mình dùng khi gửi DATA cho server
	cipher   crypto.Cipher
	cfg      protocol.TunnelConfig
}

// randomIndex sinh sender_idx ngẫu nhiên khác 0.
func randomIndex() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("sinh index: %w", err)
		}
		if v := binary.LittleEndian.Uint32(b[:]); v != 0 {
			return v, nil
		}
	}
}

// handshake gửi INIT, chờ RESP, thử lại tối đa handshakeTries lần.
func handshake(ctx context.Context, conn *net.UDPConn, local crypto.KeyPair, serverPub [32]byte) (*session, error) {
	idx, err := randomIndex()
	if err != nil {
		return nil, err
	}
	ini := crypto.NewInitiator(local, serverPub)
	buf := make([]byte, maxPacket)
	for try := 1; try <= handshakeTries; try++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		init, err := ini.CreateInit(idx, time.Now())
		if err != nil {
			return nil, fmt.Errorf("tạo INIT: %w", err)
		}
		if _, err := conn.Write(protocol.Encode(init)); err != nil {
			return nil, fmt.Errorf("gửi INIT: %w", err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(handshakeRetry)); err != nil {
			return nil, err
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // hết hạn chờ: thử lại với INIT mới
				}
				// ICMP port unreachable khi server chưa mở UDP: chờ rồi thử lại.
				time.Sleep(handshakeRetry / 4)
				break
			}
			msg, err := protocol.Decode(buf[:n])
			if err != nil {
				continue
			}
			resp, ok := msg.(*protocol.HandshakeResponse)
			if !ok {
				continue
			}
			keys, cfg, err := ini.ConsumeResponse(resp)
			if err != nil {
				continue // RESP lạ hoặc sai: giữ trạng thái chờ
			}
			c, err := crypto.NewCipher(keys)
			keys.Zero()
			if err != nil {
				return nil, fmt.Errorf("tạo cipher: %w", err)
			}
			if err := conn.SetReadDeadline(time.Time{}); err != nil {
				return nil, err
			}
			return &session{localIdx: idx, peerIdx: resp.SenderIndex, cipher: c, cfg: cfg}, nil
		}
	}
	return nil, fmt.Errorf("handshake thất bại sau %d lần", handshakeTries)
}

// send mã hóa plaintext thành DATA và gửi tới server. buf thuộc riêng goroutine gọi.
func (s *session) send(conn *net.UDPConn, buf []byte, plaintext []byte) error {
	ctr, out, err := s.cipher.Seal(buf[:protocol.DataHeaderLen], plaintext)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	protocol.AppendDataHeader(out[:0], s.peerIdx, ctr)
	if _, err := conn.Write(out); err != nil {
		return fmt.Errorf("gửi DATA: %w", err)
	}
	return nil
}

// runTestClient handshake với server, mở TUN theo TunnelConfig nhận được, gửi
// DATA rỗng để server xác nhận khóa, rồi chuyển gói TUN↔UDP tới khi ctx hủy.
// Chỉ thêm route cho dải mạng ảo (split), bỏ qua cờ full-tunnel.
func runTestClient(ctx context.Context, out io.Writer) error {
	local, err := loadPrivateKey(os.Getenv(envKeyFile))
	if err != nil {
		return err
	}
	serverPub, err := crypto.ParseKey(os.Getenv(envServerPub))
	if err != nil {
		return fmt.Errorf("%s: %w", envServerPub, err)
	}
	ep, err := netip.ParseAddrPort(os.Getenv(envEndpoint))
	if err != nil {
		return fmt.Errorf("%s: %w", envEndpoint, err)
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(ep))
	if err != nil {
		return fmt.Errorf("mở UDP: %w", err)
	}
	defer func() { _ = conn.Close() }()

	s, err := handshake(ctx, conn, local, serverPub)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(s.cfg.VirtualIP, int(s.cfg.PrefixLen))
	dev, err := tun.OpenIPv4(tunName, int(s.cfg.MTU), prefix)
	if err != nil {
		return fmt.Errorf("mở TUN: %w", err)
	}
	defer func() { _ = dev.Close() }()

	sendBuf := make([]byte, maxPacket)
	if err := s.send(conn, sendBuf, nil); err != nil { // DATA rỗng: xác nhận khóa phía server
		return err
	}
	if _, err := fmt.Fprintf(out, "%s ip=%s\n", readyMarker, s.cfg.VirtualIP); err != nil {
		return err
	}

	keepalive := defaultKeepalive
	if s.cfg.KeepaliveSeconds > 0 {
		keepalive = time.Duration(s.cfg.KeepaliveSeconds) * time.Second
	}
	errc := make(chan error, 3)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); errc <- s.tunToUDP(dev, conn, sendBuf) }()
	go func() { defer wg.Done(); errc <- s.udpToTUN(conn, dev) }()
	go func() { defer wg.Done(); errc <- s.keepalive(ctx, conn, keepalive) }()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	// Đóng socket và TUN để gỡ các vòng đọc đang chặn.
	_ = conn.Close()
	_ = dev.Close()
	wg.Wait()
	if ctx.Err() != nil {
		return nil // dừng bằng SIGINT là bình thường
	}
	return runErr
}

func (s *session) tunToUDP(dev tun.Device, conn *net.UDPConn, sendBuf []byte) error {
	pkt := make([]byte, maxPacket)
	for {
		n, err := dev.Read(pkt)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			return fmt.Errorf("đọc TUN: %w", err)
		}
		if err := s.send(conn, sendBuf, pkt[:n]); err != nil {
			return err
		}
	}
}

func (s *session) udpToTUN(conn *net.UDPConn, dev tun.Device) error {
	in := make([]byte, maxPacket)
	plain := make([]byte, maxPacket)
	for {
		n, err := conn.Read(in)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue // ICMP lỗi tạm thời: bỏ qua
		}
		msg, err := protocol.Decode(in[:n])
		if err != nil {
			continue
		}
		d, ok := msg.(*protocol.Data)
		if !ok || d.ReceiverIndex != s.localIdx {
			continue
		}
		pkt, err := s.cipher.Open(plain[:0], d.Counter, d.Ciphertext)
		if err != nil {
			continue // sai tag hoặc phát lại: bỏ
		}
		switch {
		case len(pkt) == 0:
			continue // keepalive
		case pkt[0] == ctrlPrefix:
			if len(pkt) >= 2 && pkt[1] == ctrlDisconnect {
				return errors.New("server gửi DISCONNECT")
			}
			continue
		}
		if _, err := dev.Write(pkt); err != nil {
			return fmt.Errorf("ghi TUN: %w", err)
		}
	}
}

func (s *session) keepalive(ctx context.Context, conn *net.UDPConn, every time.Duration) error {
	buf := make([]byte, protocol.DataHeaderLen+protocol.TagLen)
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tk.C:
			if err := s.send(conn, buf, nil); err != nil {
				return err
			}
		}
	}
}
