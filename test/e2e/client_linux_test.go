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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
// toàn được trong cùng tiến trình. `ip netns exec` và `env` đều exec thẳng
// (không fork), nên PID của tiến trình `ip` chính là PID client: test gửi tín
// hiệu cho nó được.
//
// Ngoài luồng cơ bản (handshake, TUN↔UDP, keepalive, thoát khi nhận
// DISCONNECT), client có hai khả năng chỉ để kiểm thử VU-12:
//   - rekey: handshake lại theo chu kỳ VEILNET_E2E_REKEY_EVERY (thay cho
//     REKEY_AFTER_TIME 120 s) trên cùng socket, trong khi gói vẫn chạy; khóa
//     cũ giữ lại để nhận gói đang bay.
//   - roaming: nhận SIGUSR2 thì mở socket UDP mới từ IP VEILNET_E2E_ROAM_ADDR
//     (cổng khác), giữ nguyên khóa phiên, đóng socket cũ.

// Biến môi trường truyền cấu hình cho tiến trình client con. Khóa riêng chỉ
// truyền qua đường dẫn file 0600, không qua env hay đối số.
const (
	envHelper     = "VEILNET_E2E_HELPER"
	envKeyFile    = "VEILNET_E2E_KEY_FILE"
	envServerPub  = "VEILNET_E2E_SERVER_PUB"
	envEndpoint   = "VEILNET_E2E_ENDPOINT"
	envRekeyEvery = "VEILNET_E2E_REKEY_EVERY"     // vd "2s"; rỗng = không rekey
	envRoamAddr   = "VEILNET_E2E_ROAM_ADDR"       // IP nguồn mới khi nhận SIGUSR2
	envHsTries    = "VEILNET_E2E_HANDSHAKE_TRIES" // mặc định handshakeTries

	// readyMarker được client in ra stdout sau khi handshake xong, mở TUN và
	// gửi DATA rỗng xác nhận khóa: `VEILNET_E2E_READY ip=10.8.0.x`.
	readyMarker = "VEILNET_E2E_READY"
	// rekeyedMarker: `VEILNET_E2E_REKEYED n=<k>` sau mỗi lần đổi khóa xong.
	rekeyedMarker = "VEILNET_E2E_REKEYED"
	// roamedMarker: `VEILNET_E2E_ROAMED local=<ip:port>` sau khi đổi socket.
	roamedMarker = "VEILNET_E2E_ROAMED"

	helperTestName   = "TestHelperEncryptedClient"
	handshakeRetry   = 2 * time.Second // ngắn hơn HANDSHAKE_RETRY 5 s cho test nhanh
	handshakeTries   = 10
	maxPacket        = 65535
	ctrlPrefix       = 0x00 // plaintext DATA bắt đầu bằng 0x00 = điều khiển
	ctrlDisconnect   = 0x01
	defaultKeepalive = 15 * time.Second
)

// errDisconnect: server gửi DISCONNECT (kick/disable). Test kick tìm chuỗi
// "DISCONNECT" trong log client.
var errDisconnect = errors.New("server gửi DISCONNECT")

// TestHelperEncryptedClient không phải test thật: nó là thân tiến trình client
// con. Chạy trực tiếp (không có VEILNET_E2E_HELPER) thì bỏ qua.
func TestHelperEncryptedClient(t *testing.T) {
	if os.Getenv(envHelper) != "client" {
		t.Skip("chỉ chạy như tiến trình client con của các test E2E")
	}
	// Đăng ký SIGUSR2 trước handshake: mặc định tín hiệu này giết tiến trình.
	roam := make(chan os.Signal, 1)
	signal.Notify(roam, syscall.SIGUSR2)
	defer signal.Stop(roam)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runTestClient(ctx, os.Stdout, roam); err != nil {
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

// session là một bộ khóa sau handshake.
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

// testClient giữ trạng thái client. conn, cur, prev đổi khi roaming/rekey nên
// dùng atomic.Pointer; các goroutine luôn đọc bản mới nhất.
type testClient struct {
	local     crypto.KeyPair
	serverPub [32]byte
	server    *net.UDPAddr
	tries     int
	out       io.Writer

	conn atomic.Pointer[net.UDPConn] // socket hiện tại
	cur  atomic.Pointer[session]     // khóa gửi + nhận
	prev atomic.Pointer[session]     // khóa trước lần rekey gần nhất, chỉ để nhận
	dev  tun.Device                  // gán trước lần cur.Store đầu tiên

	respc chan *protocol.HandshakeResponse // vòng đọc UDP chuyển RESP cho handshake
	errc  chan error                       // lỗi không phục hồi được của các goroutine
	wg    sync.WaitGroup
}

// goRun chạy f trong goroutine được đếm; chỉ báo lỗi khác nil (vòng đọc của
// socket cũ sau roaming trả nil).
func (c *testClient) goRun(f func() error) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if err := f(); err != nil {
			select {
			case c.errc <- err:
			default:
			}
		}
	}()
}

// handshake gửi INIT qua socket hiện tại và chờ RESP từ vòng đọc, thử lại tối
// đa c.tries lần. Dùng cho cả handshake đầu và rekey.
func (c *testClient) handshake(ctx context.Context) (*session, error) {
	idx, err := randomIndex()
	if err != nil {
		return nil, err
	}
	ini := crypto.NewInitiator(c.local, c.serverPub)
	for try := 1; try <= c.tries; try++ {
		init, err := ini.CreateInit(idx, time.Now())
		if err != nil {
			return nil, fmt.Errorf("tạo INIT: %w", err)
		}
		// Lỗi gửi (vd ICMP port unreachable khi server chưa mở UDP) chỉ cần thử lại.
		_, _ = c.conn.Load().Write(protocol.Encode(init))
		if s, ok, err := c.awaitResponse(ctx, ini, idx); ok || err != nil {
			return s, err
		}
	}
	return nil, fmt.Errorf("handshake thất bại sau %d lần", c.tries)
}

// awaitResponse chờ RESP hợp lệ trong handshakeRetry. ok = false khi hết hạn.
func (c *testClient) awaitResponse(ctx context.Context, ini *crypto.Initiator, idx uint32) (*session, bool, error) {
	timer := time.NewTimer(handshakeRetry)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
			return nil, false, nil
		case resp := <-c.respc:
			keys, cfg, err := ini.ConsumeResponse(resp)
			if err != nil {
				continue // RESP của INIT cũ hoặc sai: giữ trạng thái chờ
			}
			cph, err := crypto.NewCipher(keys)
			keys.Zero()
			if err != nil {
				return nil, false, fmt.Errorf("tạo cipher: %w", err)
			}
			return &session{localIdx: idx, peerIdx: resp.SenderIndex, cipher: cph, cfg: cfg}, true, nil
		}
	}
}

// send mã hóa plaintext bằng khóa hiện tại thành DATA và gửi qua socket hiện
// tại. buf thuộc riêng goroutine gọi. Lỗi do socket cũ vừa bị đóng khi
// roaming thì bỏ qua (gói đó coi như mất).
func (c *testClient) send(buf, plaintext []byte) error {
	s, conn := c.cur.Load(), c.conn.Load()
	ctr, out, err := s.cipher.Seal(buf[:protocol.DataHeaderLen], plaintext)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	protocol.AppendDataHeader(out[:0], s.peerIdx, ctr)
	if _, err := conn.Write(out); err != nil {
		if errors.Is(err, net.ErrClosed) && c.conn.Load() != conn {
			return nil
		}
		return fmt.Errorf("gửi DATA: %w", err)
	}
	return nil
}

// runTestClient handshake với server, mở TUN theo TunnelConfig nhận được, gửi
// DATA rỗng để server xác nhận khóa, rồi chuyển gói TUN↔UDP tới khi ctx hủy.
// Chỉ thêm route cho dải mạng ảo (split), bỏ qua cờ full-tunnel.
func runTestClient(parent context.Context, out io.Writer, roamSig <-chan os.Signal) error {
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
	tries, rekeyEvery, roamIP, err := helperOptions()
	if err != nil {
		return err
	}
	c := &testClient{
		local: local, serverPub: serverPub, server: net.UDPAddrFromAddrPort(ep), tries: tries, out: out,
		respc: make(chan *protocol.HandshakeResponse, 4), errc: make(chan error, 8),
	}
	conn, err := net.DialUDP("udp", nil, c.server)
	if err != nil {
		return fmt.Errorf("mở UDP: %w", err)
	}
	c.conn.Store(conn)

	ctx, cancel := context.WithCancel(parent)
	ctrlDone := make(chan struct{})
	// Dừng theo thứ tự: hủy ctx → chờ vòng điều khiển (có thể đang đổi socket)
	// → đóng socket hiện tại và TUN để gỡ các vòng đọc đang chặn → chờ hết.
	defer func() {
		cancel()
		<-ctrlDone
		_ = c.conn.Load().Close()
		if c.dev != nil {
			_ = c.dev.Close()
		}
		c.wg.Wait()
	}()
	c.goRun(func() error { return c.readLoop(conn) }) // cần chạy trước để nhận RESP

	s, err := c.handshake(ctx)
	if err != nil {
		close(ctrlDone)
		return err
	}
	prefix := netip.PrefixFrom(s.cfg.VirtualIP, int(s.cfg.PrefixLen))
	if c.dev, err = tun.OpenIPv4(tunName, int(s.cfg.MTU), prefix); err != nil {
		close(ctrlDone)
		return fmt.Errorf("mở TUN: %w", err)
	}
	c.cur.Store(s)

	sendBuf := make([]byte, maxPacket)
	if err := c.send(sendBuf, nil); err != nil { // DATA rỗng: xác nhận khóa phía server
		close(ctrlDone)
		return err
	}
	if _, err := fmt.Fprintf(out, "%s ip=%s\n", readyMarker, s.cfg.VirtualIP); err != nil {
		close(ctrlDone)
		return err
	}

	keepalive := defaultKeepalive
	if s.cfg.KeepaliveSeconds > 0 {
		keepalive = time.Duration(s.cfg.KeepaliveSeconds) * time.Second
	}
	c.goRun(func() error { return c.tunToUDP(sendBuf) })
	c.goRun(func() error { return c.keepalive(ctx, keepalive) })
	go func() {
		defer close(ctrlDone)
		if err := c.control(ctx, rekeyEvery, roamIP, roamSig); err != nil && ctx.Err() == nil {
			select {
			case c.errc <- err:
			default:
			}
		}
	}()

	select {
	case <-parent.Done():
		return nil // dừng bằng SIGINT là bình thường
	case err := <-c.errc:
		return err
	}
}

// helperOptions đọc các tùy chọn kiểm thử từ env.
func helperOptions() (tries int, rekeyEvery time.Duration, roam netip.Addr, err error) {
	tries = handshakeTries
	if v := os.Getenv(envHsTries); v != "" {
		if tries, err = strconv.Atoi(v); err != nil || tries < 1 {
			return 0, 0, roam, fmt.Errorf("%s=%q không hợp lệ", envHsTries, v)
		}
	}
	if v := os.Getenv(envRekeyEvery); v != "" {
		if rekeyEvery, err = time.ParseDuration(v); err != nil || rekeyEvery <= 0 {
			return 0, 0, roam, fmt.Errorf("%s=%q không hợp lệ", envRekeyEvery, v)
		}
	}
	if v := os.Getenv(envRoamAddr); v != "" {
		if roam, err = netip.ParseAddr(v); err != nil {
			return 0, 0, roam, fmt.Errorf("%s: %w", envRoamAddr, err)
		}
	}
	return tries, rekeyEvery, roam, nil
}

// readLoop đọc một socket: RESP chuyển cho handshake, DATA giải mã bằng khóa
// hiện tại hoặc khóa trước rekey rồi ghi vào TUN. Socket bị thay khi roaming
// thì vòng đọc của nó kết thúc êm (trả nil).
func (c *testClient) readLoop(conn *net.UDPConn) error {
	in := make([]byte, maxPacket)
	plain := make([]byte, maxPacket)
	for {
		n, err := conn.Read(in)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				if c.conn.Load() != conn {
					return nil
				}
				return err
			}
			continue // ICMP lỗi tạm thời: bỏ qua
		}
		msg, err := protocol.Decode(in[:n])
		if err != nil {
			continue
		}
		switch m := msg.(type) {
		case *protocol.HandshakeResponse:
			select {
			case c.respc <- m:
			default: // không ai chờ: bỏ
			}
		case *protocol.Data:
			if err := c.handleData(m, plain); err != nil {
				return err
			}
		}
	}
}

// handleData giải mã một DATA. Gói không thuộc khóa nào, sai tag hay phát lại thì bỏ.
func (c *testClient) handleData(d *protocol.Data, plain []byte) error {
	var s *session
	for _, cand := range []*session{c.cur.Load(), c.prev.Load()} {
		if cand != nil && cand.localIdx == d.ReceiverIndex {
			s = cand
			break
		}
	}
	if s == nil {
		return nil
	}
	pkt, err := s.cipher.Open(plain[:0], d.Counter, d.Ciphertext)
	if err != nil {
		return nil
	}
	switch {
	case len(pkt) == 0:
		return nil // keepalive
	case pkt[0] == ctrlPrefix:
		if len(pkt) >= 2 && pkt[1] == ctrlDisconnect {
			return errDisconnect
		}
		return nil
	}
	if _, err := c.dev.Write(pkt); err != nil {
		return fmt.Errorf("ghi TUN: %w", err)
	}
	return nil
}

func (c *testClient) tunToUDP(sendBuf []byte) error {
	pkt := make([]byte, maxPacket)
	for {
		n, err := c.dev.Read(pkt)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			return fmt.Errorf("đọc TUN: %w", err)
		}
		if err := c.send(sendBuf, pkt[:n]); err != nil {
			return err
		}
	}
}

func (c *testClient) keepalive(ctx context.Context, every time.Duration) error {
	buf := make([]byte, protocol.DataHeaderLen+protocol.TagLen)
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tk.C:
			if err := c.send(buf, nil); err != nil {
				return err
			}
		}
	}
}

// control chạy rekey theo chu kỳ và roaming khi có SIGUSR2, tuần tự trong một
// goroutine nên hai việc không chồng nhau.
func (c *testClient) control(ctx context.Context, rekeyEvery time.Duration, roam netip.Addr, roamSig <-chan os.Signal) error {
	var tick <-chan time.Time
	if rekeyEvery > 0 {
		tk := time.NewTicker(rekeyEvery)
		defer tk.Stop()
		tick = tk.C
	}
	buf := make([]byte, protocol.DataHeaderLen+protocol.TagLen)
	for n := 0; ; {
		select {
		case <-ctx.Done():
			return nil
		case <-tick:
			if err := c.rekey(ctx, buf); err != nil {
				return fmt.Errorf("rekey: %w", err)
			}
			n++
			if _, err := fmt.Fprintf(c.out, "%s n=%d\n", rekeyedMarker, n); err != nil {
				return err
			}
		case <-roamSig:
			if !roam.IsValid() {
				return fmt.Errorf("nhận SIGUSR2 nhưng thiếu %s", envRoamAddr)
			}
			if err := c.roam(roam, buf); err != nil {
				return fmt.Errorf("roaming: %w", err)
			}
		}
	}
}

// rekey handshake lại trên socket hiện tại (protocol.md 4.6: client khởi tạo),
// chuyển sang khóa mới để gửi, giữ khóa cũ để nhận gói server còn gửi bằng
// khóa cũ tới khi nó xác nhận khóa mới, rồi gửi DATA rỗng để xác nhận ngay.
func (c *testClient) rekey(ctx context.Context, buf []byte) error {
	s, err := c.handshake(ctx)
	if err != nil {
		return err
	}
	c.prev.Store(c.cur.Load())
	c.cur.Store(s)
	return c.send(buf, nil)
}

// roam mở socket mới từ IP nguồn ip (cổng khác cổng cũ để endpoint sau NAT
// chắc chắn đổi), giữ nguyên khóa, đóng socket cũ, rồi gửi DATA rỗng để server
// học endpoint mới (protocol.md 4.4).
func (c *testClient) roam(ip netip.Addr, buf []byte) error {
	old := c.conn.Load()
	port := 0
	if la, ok := old.LocalAddr().(*net.UDPAddr); ok {
		port = la.Port + 1
		if port > 65535 {
			port = la.Port - 1
		}
	}
	nc, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), c.server) // #nosec G115 -- port trong 1..65535.
	if err != nil {                                                                                        // cổng bận: để kernel chọn
		if nc, err = net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)), c.server); err != nil {
			return fmt.Errorf("mở socket từ %s: %w", ip, err)
		}
	}
	c.conn.Store(nc)
	c.goRun(func() error { return c.readLoop(nc) })
	_ = old.Close()
	if err := c.send(buf, nil); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.out, "%s local=%s\n", roamedMarker, nc.LocalAddr())
	return err
}
