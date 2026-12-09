package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// PlainReceiverIndex là receiver_idx của mọi gói DATA ở chế độ plaintext.
const PlainReceiverIndex uint32 = 0

// maxUDPPacket đủ chứa mọi datagram UDP.
const maxUDPPacket = 65535

// Lỗi khi mở gói DATA plaintext.
var (
	ErrPlainTag     = errors.New("server: tag plaintext phải là 16 byte 0")
	ErrNotIPv4      = errors.New("server: không phải gói IPv4")
	ErrSpoofedSrc   = errors.New("server: IP nguồn không khớp client")
	ErrNoEndpoint   = errors.New("server: chưa biết endpoint của client")
	errInvalidSetup = errors.New("server: tham số không hợp lệ")
)

// PlainStats là bộ đếm gói của PlainServer.
type PlainStats struct {
	RxPackets, TxPackets uint64 // UDP -> TUN, TUN -> UDP
	RxBytes, TxBytes     uint64 // byte gói IP
	Dropped              uint64
}

// PlainServer là server thô của tuần 1 (VU-05): chuyển gói IP giữa TUN và
// UDP, KHÔNG mã hóa, cho đúng một client có IP ảo tĩnh. Gói DATA giữ đúng
// bố cục của docs/protocol.md, tag 16 byte được thay bằng 16 byte 0.
// Chế độ này chỉ bật bằng cờ --insecure-plain và sẽ bị xóa ở VU-07.
type PlainServer struct {
	conn     net.PacketConn
	dev      tun.Device
	clientIP netip.Addr
	log      *slog.Logger

	endpoint atomic.Pointer[netip.AddrPort]
	counter  atomic.Uint64

	rxPackets, txPackets atomic.Uint64
	rxBytes, txBytes     atomic.Uint64
	dropped              atomic.Uint64
}

// NewPlain tạo PlainServer. Run sở hữu conn và dev: đóng cả hai khi dừng.
func NewPlain(conn net.PacketConn, dev tun.Device, clientIP netip.Addr, log *slog.Logger) (*PlainServer, error) {
	if conn == nil || dev == nil || !clientIP.Is4() {
		return nil, fmt.Errorf("%w: cần conn, dev và IPv4 của client", errInvalidSetup)
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &PlainServer{conn: conn, dev: dev, clientIP: clientIP, log: log}, nil
}

// Endpoint trả địa chỉ UDP gần nhất client gửi gói hợp lệ tới.
func (s *PlainServer) Endpoint() (netip.AddrPort, bool) {
	if p := s.endpoint.Load(); p != nil {
		return *p, true
	}
	return netip.AddrPort{}, false
}

// Stats trả bộ đếm hiện tại.
func (s *PlainServer) Stats() PlainStats {
	return PlainStats{
		RxPackets: s.rxPackets.Load(), TxPackets: s.txPackets.Load(),
		RxBytes: s.rxBytes.Load(), TxBytes: s.txBytes.Load(),
		Dropped: s.dropped.Load(),
	}
}

// Run chạy hai vòng UDP->TUN và TUN->UDP tới khi ctx bị hủy hoặc một vòng
// gặp lỗi không phục hồi được. Khi ctx bị hủy, Run trả nil.
func (s *PlainServer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	fail := func(err error) {
		errOnce.Do(func() { firstErr = err })
		cancel()
	}
	for _, loop := range []func() error{s.udpToTUN, s.tunToUDP} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := loop(); err != nil && ctx.Err() == nil {
				fail(err)
			}
		}()
	}

	<-ctx.Done()
	// Đóng để đánh thức hai goroutine đang chờ đọc.
	closeErr := errors.Join(s.conn.Close(), s.dev.Close())
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	if closeErr != nil && !isClosed(closeErr) {
		s.log.Warn("đóng server lỗi", "err", closeErr)
	}
	return nil
}

func (s *PlainServer) udpToTUN() error {
	buf := make([]byte, maxUDPPacket)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("đọc UDP: %w", err)
		}
		pkt, err := s.openPlain(buf[:n])
		if err != nil {
			s.drop("UDP->TUN", err)
			continue
		}
		s.learnEndpoint(from)
		if len(pkt) == 0 {
			continue // keepalive
		}
		if _, err := s.dev.Write(pkt); err != nil {
			if isClosed(err) {
				return err
			}
			s.drop("UDP->TUN", err)
			continue
		}
		s.rxPackets.Add(1)
		s.rxBytes.Add(uint64(len(pkt)))
	}
}

// openPlain kiểm gói DATA plaintext và trả gói IP bên trong (rỗng nếu là
// keepalive). Gói điều khiển (byte đầu 0x00) bị bỏ ở chế độ này.
func (s *PlainServer) openPlain(b []byte) ([]byte, error) {
	msg, err := protocol.Decode(b)
	if err != nil {
		return nil, err
	}
	data, ok := msg.(*protocol.Data)
	if !ok {
		return nil, fmt.Errorf("bỏ gói %s ở chế độ plaintext", msg.Type())
	}
	ct := data.Ciphertext
	pkt, tag := ct[:len(ct)-protocol.TagLen], ct[len(ct)-protocol.TagLen:]
	for _, x := range tag {
		if x != 0 {
			return nil, ErrPlainTag
		}
	}
	if len(pkt) == 0 {
		return pkt, nil
	}
	src, _, err := ipv4Addrs(pkt)
	if err != nil {
		return nil, err
	}
	// Chống giả mạo: gói từ client phải mang đúng IP ảo của client.
	if src != s.clientIP {
		return nil, fmt.Errorf("%w: %s", ErrSpoofedSrc, src)
	}
	return pkt, nil
}

func (s *PlainServer) learnEndpoint(from net.Addr) {
	ua, ok := from.(*net.UDPAddr)
	if !ok {
		return
	}
	ap := ua.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if old := s.endpoint.Load(); old != nil && *old == ap {
		return
	}
	s.endpoint.Store(&ap)
	s.log.Info("endpoint client", "ip", s.clientIP, "endpoint", ap)
}

func (s *PlainServer) tunToUDP() error {
	mtu := s.dev.MTU()
	in := make([]byte, mtu)
	out := make([]byte, 0, protocol.MaxDataOverhead+mtu)
	var zeroTag [protocol.TagLen]byte
	for {
		n, err := s.dev.Read(in)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				s.drop("TUN->UDP", err)
				continue
			}
			return fmt.Errorf("đọc TUN: %w", err)
		}
		pkt := in[:n]
		_, dst, err := ipv4Addrs(pkt)
		if err != nil {
			s.drop("TUN->UDP", err)
			continue
		}
		if dst != s.clientIP {
			s.drop("TUN->UDP", fmt.Errorf("không có phiên cho %s", dst))
			continue
		}
		ep, ok := s.Endpoint()
		if !ok {
			s.drop("TUN->UDP", ErrNoEndpoint)
			continue
		}
		out = protocol.AppendDataHeader(out[:0], PlainReceiverIndex, s.counter.Add(1)-1)
		out = append(out, pkt...)
		out = append(out, zeroTag[:]...)
		if _, err := s.conn.WriteTo(out, net.UDPAddrFromAddrPort(ep)); err != nil {
			if isClosed(err) {
				return err
			}
			s.drop("TUN->UDP", err)
			continue
		}
		s.txPackets.Add(1)
		s.txBytes.Add(uint64(n)) // #nosec G115 -- n là số byte đọc được, không âm.
	}
}

func (s *PlainServer) drop(dir string, err error) {
	s.dropped.Add(1)
	s.log.Debug("bỏ gói", "dir", dir, "err", err)
}

// ipv4Addrs đọc IP nguồn và đích của gói IPv4 (không log nội dung gói).
func ipv4Addrs(pkt []byte) (src, dst netip.Addr, err error) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return src, dst, ErrNotIPv4
	}
	return netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), nil
}

func isClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}
