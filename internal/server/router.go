package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// Lỗi khi định tuyến gói.
var (
	ErrNoHandshaker = errors.New("server: chưa có handshaker (VU-07)")
	ErrUnknownIndex = errors.New("server: receiver_idx không thuộc phiên nào")
	ErrNoRoute      = errors.New("server: không có phiên cho IP đích")
)

// Thông điệp điều khiển trong plaintext DATA (docs/protocol.md mục 2.4).
const (
	ctrlPrefix     = 0x00
	ctrlDisconnect = 0x01
)

// bufSize đủ cho một datagram UDP lớn nhất cộng overhead DATA.
const bufSize = maxUDPPacket + protocol.MaxDataOverhead

// HandshakeResult là kết quả một INIT hợp lệ. Router gọi đúng một trong hai
// hàm Complete hoặc Abort.
type HandshakeResult struct {
	DeviceID  string
	VirtualIP netip.Addr
	PeerIndex uint32 // sender_idx của client trong INIT
	// Complete dựng gói RESP với sender_idx = localIndex (bảng phiên giữ trước)
	// và trả khóa phiên. Khóa phụ thuộc localIndex nên chỉ có sau bước này.
	Complete func(localIndex uint32) (resp []byte, keys crypto.SessionKeys, err error)
	// Abort hủy handshake bỏ ngang (xóa transcript). Có thể nil.
	Abort func()
}

// Handshaker xử lý HANDSHAKE_INIT theo docs/protocol.md mục 4.5: kiểm mac1,
// giới hạn tốc độ theo IP nguồn, giải c_pub, tra thiết bị (gọi
// Manager.HandshakeAllowed ở bước 5), kiểm timestamp, cấp IP ảo.
// CryptoHandshaker là bản thật.
type Handshaker interface {
	ConsumeInit(ctx context.Context, init *protocol.HandshakeInit, from netip.AddrPort) (HandshakeResult, error)
}

// Router chuyển gói giữa UDP và TUN cho nhiều phiên mã hóa (VU-07, VU-08).
type Router struct {
	conn     net.PacketConn
	dev      tun.Device
	mgr      *Manager
	hs       Handshaker
	network  netip.Prefix
	serverIP netip.Addr
	log      *slog.Logger

	pool    sync.Pool
	dropped atomic.Uint64
}

// NewRouter tạo Router. network là dải IP ảo (server là địa chỉ .1). hs có
// thể nil: khi đó mọi INIT bị bỏ. Run sở hữu conn và dev: đóng cả hai khi dừng.
func NewRouter(conn net.PacketConn, dev tun.Device, mgr *Manager, hs Handshaker, network netip.Prefix, log *slog.Logger) (*Router, error) {
	if conn == nil || dev == nil || mgr == nil || !network.IsValid() || !network.Addr().Is4() {
		return nil, fmt.Errorf("%w: cần conn, dev, manager và dải IPv4", errInvalidSetup)
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	network = network.Masked()
	r := &Router{
		conn: conn, dev: dev, mgr: mgr, hs: hs,
		network: network, serverIP: network.Addr().Next(),
		log: log,
	}
	r.pool.New = func() any { b := make([]byte, bufSize); return &b }
	mgr.SetCloseHook(r.sendDisconnect)
	return r, nil
}

// Dropped trả số gói đã bỏ.
func (r *Router) Dropped() uint64 { return r.dropped.Load() }

// Run chạy hai vòng UDP→TUN và TUN→UDP tới khi ctx bị hủy (trả nil) hoặc một
// vòng gặp lỗi không phục hồi được. Khi dừng, mọi phiên bị hủy.
func (r *Router) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	loops := []func(context.Context) error{r.udpLoop, r.tunLoop, r.mgr.RunExpiry}
	for _, loop := range loops {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := loop(ctx); err != nil && ctx.Err() == nil {
				errOnce.Do(func() { firstErr = err })
				cancel()
			}
		}()
	}
	<-ctx.Done()
	closeErr := errors.Join(r.conn.Close(), r.dev.Close())
	wg.Wait()
	r.mgr.SetCloseHook(nil) // conn đã đóng, không gửi DISCONNECT được nữa
	r.mgr.Shutdown()
	if firstErr != nil {
		return firstErr
	}
	if closeErr != nil && !isClosed(closeErr) {
		r.log.Warn("đóng router lỗi", "err", closeErr)
	}
	return nil
}

func (r *Router) getBuf() *[]byte  { return r.pool.Get().(*[]byte) }
func (r *Router) putBuf(b *[]byte) { r.pool.Put(b) }

func (r *Router) udpLoop(ctx context.Context) error {
	in := r.getBuf()
	defer r.putBuf(in)
	for {
		n, from, err := r.conn.ReadFrom(*in)
		if err != nil {
			return fmt.Errorf("đọc UDP: %w", err)
		}
		ap, ok := udpAddrPort(from)
		if !ok {
			continue
		}
		if err := r.handleUDP(ctx, (*in)[:n], ap); err != nil {
			if isClosed(err) {
				return err
			}
			r.drop("UDP", err)
		}
	}
}

func (r *Router) handleUDP(ctx context.Context, b []byte, from netip.AddrPort) error {
	msg, err := protocol.Decode(b)
	if err != nil {
		return err
	}
	switch m := msg.(type) {
	case *protocol.Data:
		return r.handleData(m, from)
	case *protocol.HandshakeInit:
		return r.handleInit(ctx, m, from)
	default:
		return fmt.Errorf("bỏ gói %s", msg.Type())
	}
}

func (r *Router) handleInit(ctx context.Context, m *protocol.HandshakeInit, from netip.AddrPort) (err error) {
	if r.hs == nil {
		return ErrNoHandshaker
	}
	res, err := r.hs.ConsumeInit(ctx, m, from)
	if err != nil {
		return fmt.Errorf("INIT: %w", err)
	}
	idx := r.mgr.Table.Reserve()
	defer func() {
		if err != nil { // bỏ ngang: trả chỉ số, xóa transcript, trả IP nếu chưa có phiên
			r.mgr.Table.Unreserve(idx)
			if res.Abort != nil {
				res.Abort()
			}
			r.mgr.abortHandshake(res.DeviceID)
		}
	}()
	if !r.network.Contains(res.VirtualIP) || res.VirtualIP == r.serverIP {
		return fmt.Errorf("INIT: IP ảo %s ngoài dải", res.VirtualIP)
	}
	resp, keys, err := res.Complete(idx)
	if err != nil {
		return fmt.Errorf("RESP: %w", err)
	}
	defer keys.Zero()
	c, err := crypto.NewCipher(keys)
	if err != nil {
		return fmt.Errorf("INIT: %w", err)
	}
	if _, err := r.mgr.InstallReserved(idx, res.DeviceID, res.VirtualIP, res.PeerIndex, c); err != nil {
		return fmt.Errorf("INIT: %w", err)
	}
	// RESP về IP nguồn của INIT; endpoint phiên chỉ đổi khi có DATA hợp lệ (mục 4.4).
	// Gửi lỗi thì phiên next vẫn nằm đó tới khi hết hạn; client sẽ thử lại.
	if _, werr := r.conn.WriteTo(resp, net.UDPAddrFromAddrPort(from)); werr != nil {
		r.drop("RESP", werr)
		return nil
	}
	r.log.Debug("handshake", "device", res.DeviceID, "ip", res.VirtualIP)
	return nil
}

func (r *Router) handleData(m *protocol.Data, from netip.AddrPort) error {
	kp, s, ok := r.mgr.Table.Lookup(m.ReceiverIndex)
	if !ok {
		return ErrUnknownIndex
	}
	// Khóa quá REJECT_AFTER_TIME: bỏ trước khi Open (rẻ hơn), không xác nhận,
	// không học endpoint. Vòng quét Expire sẽ gỡ keypair này khỏi bảng.
	if kp.Expired(r.mgr.now()) {
		return fmt.Errorf("DATA từ %s: %w", s.DeviceID, crypto.ErrKeyExpired)
	}
	buf := r.getBuf()
	defer r.putBuf(buf)
	pkt, err := kp.Cipher.Open((*buf)[:0], m.Counter, m.Ciphertext)
	if err != nil {
		return fmt.Errorf("DATA từ %s: %w", s.DeviceID, err)
	}
	// Gói đã xác thực: xác nhận khóa next và học endpoint (roaming).
	if r.mgr.Table.Confirm(kp, from, r.mgr.now()) {
		r.mgr.Confirmed(s)
	}
	switch {
	case len(pkt) == 0:
		return nil // keepalive
	case pkt[0] == ctrlPrefix:
		if len(pkt) >= 2 && pkt[1] == ctrlDisconnect {
			r.mgr.Disconnect(s.DeviceID)
		}
		return nil
	}
	src, dst, err := ipv4Addrs(pkt)
	if err != nil {
		return err
	}
	// Chống giả mạo: client chỉ được gửi gói mang đúng IP ảo của nó.
	if src != s.VirtualIP {
		return fmt.Errorf("%w: thiết bị %s gửi %s", ErrSpoofedSrc, s.DeviceID, src)
	}
	s.AddRx(len(pkt))
	if r.network.Contains(dst) && dst != r.serverIP {
		peer, pkp, ok := r.mgr.Table.Route(dst)
		if !ok {
			return fmt.Errorf("%w %s", ErrNoRoute, dst)
		}
		return r.seal(peer, pkp, pkt)
	}
	// Gói cho server hoặc ra Internet: ghi vào TUN để kernel NAT.
	if _, err := r.dev.Write(pkt); err != nil {
		return fmt.Errorf("ghi TUN: %w", err)
	}
	return nil
}

func (r *Router) tunLoop(context.Context) error {
	in := r.getBuf()
	defer r.putBuf(in)
	for {
		n, err := r.dev.Read(*in)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				r.drop("TUN", err)
				continue
			}
			return fmt.Errorf("đọc TUN: %w", err)
		}
		if err := r.routeFromTUN((*in)[:n]); err != nil {
			if isClosed(err) {
				return err
			}
			r.drop("TUN", err)
		}
	}
}

func (r *Router) routeFromTUN(pkt []byte) error {
	_, dst, err := ipv4Addrs(pkt)
	if err != nil {
		return err
	}
	s, kp, ok := r.mgr.Table.Route(dst)
	if !ok {
		return fmt.Errorf("%w %s", ErrNoRoute, dst)
	}
	return r.seal(s, kp, pkt)
}

// seal mã hóa pkt bằng khóa current của phiên và gửi tới endpoint.
func (r *Router) seal(s *Session, kp *Keypair, pkt []byte) error {
	if err := r.send(s, kp, pkt); err != nil {
		return err
	}
	if len(pkt) > 0 && pkt[0] != ctrlPrefix {
		s.AddTx(len(pkt))
	}
	return nil
}

func (r *Router) send(s *Session, kp *Keypair, plaintext []byte) error {
	// Không Seal bằng khóa quá REJECT_AFTER_TIME (áp cho cả TUN→UDP, chuyển
	// client↔client và DISCONNECT). Client phải rekey trước mốc này.
	if kp.Expired(r.mgr.now()) {
		return fmt.Errorf("Seal cho %s: %w", s.DeviceID, crypto.ErrKeyExpired)
	}
	ep, ok := s.Endpoint()
	if !ok {
		return ErrNoEndpoint
	}
	buf := r.getBuf()
	defer r.putBuf(buf)
	// Seal ghi ciphertext ngay sau 16 byte header để trống, rồi điền header
	// (counter chỉ biết sau Seal) vào chỗ đó, không sao chép thêm.
	// Seal trả crypto.ErrKeyExpired khi counter chạm REJECT_AFTER_MESSAGES:
	// bỏ gói như mọi lỗi khác, chờ client rekey.
	ctr, out, err := kp.Cipher.Seal((*buf)[:protocol.DataHeaderLen], plaintext)
	if err != nil {
		return fmt.Errorf("Seal cho %s: %w", s.DeviceID, err)
	}
	protocol.AppendDataHeader(out[:0], kp.PeerIndex, ctr)
	if _, err := r.conn.WriteTo(out, net.UDPAddrFromAddrPort(ep)); err != nil {
		return fmt.Errorf("gửi UDP: %w", err)
	}
	return nil
}

// sendDisconnect là hook của Manager: báo client trước khi hủy phiên.
func (r *Router) sendDisconnect(s *Session, kp *Keypair) {
	if err := r.send(s, kp, []byte{ctrlPrefix, ctrlDisconnect}); err != nil {
		r.drop("DISCONNECT", err)
	}
}

func (r *Router) drop(dir string, err error) {
	r.dropped.Add(1)
	r.log.Debug("bỏ gói", "dir", dir, "err", err)
}

func udpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
