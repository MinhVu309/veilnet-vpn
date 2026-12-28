package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// Lỗi của CryptoHandshaker.
var (
	// ErrDeviceNotFound: DeviceLookup không có thiết bị với khóa công khai này.
	ErrDeviceNotFound = errors.New("server: không có thiết bị với khóa này")
	// ErrRateLimited: INIT bị InitLimiter chặn (VI-08).
	ErrRateLimited = errors.New("server: INIT vượt giới hạn tốc độ")
)

// DeviceInfo là phần thông tin thiết bị server cần khi handshake.
type DeviceInfo struct {
	ID       string
	StaticIP netip.Addr // zero = cấp động
	Enabled  bool       // thiết bị và người dùng đều đang bật
}

// DeviceLookup tra thiết bị theo khóa công khai tĩnh; không thấy thì trả lỗi
// bọc ErrDeviceNotFound. Khai báo ở phía dùng: store.DeviceStore (TR-04/TR-07)
// được bọc thành hàm này ở cmd/veilnet-server.
type DeviceLookup func(ctx context.Context, pub [32]byte) (DeviceInfo, error)

// InitLimiter giới hạn INIT theo IP nguồn; crypto.InitLimiter (VI-08) thỏa interface này.
type InitLimiter interface {
	Allow(src netip.Addr, now time.Time) bool
}

// TunnelParams là phần TunnelConfig giống nhau cho mọi client.
type TunnelParams struct {
	Network          netip.Prefix // dải IP ảo, lấy độ dài prefix
	FullTunnel       bool
	MTU              uint16
	DNS              netip.Addr // zero = không đẩy DNS
	KeepaliveSeconds uint16
}

// CryptoHandshaker là Handshaker thật: crypto.Responder (VI-05) + DeviceLookup
// + Allocator của Manager, theo thứ tự rẻ → đắt của docs/protocol.md mục 4.5.
type CryptoHandshaker struct {
	local   crypto.KeyPair
	lookup  DeviceLookup
	mgr     *Manager
	guard   crypto.TimestampGuard
	limiter InitLimiter
	params  TunnelParams
}

var _ Handshaker = (*CryptoHandshaker)(nil)

// NewCryptoHandshaker tạo handshaker với khóa tĩnh của server. limiter có thể
// nil (không giới hạn). IP ảo cấp qua Allocator đã truyền cho NewManager.
func NewCryptoHandshaker(local crypto.KeyPair, lookup DeviceLookup, mgr *Manager, limiter InitLimiter, p TunnelParams) (*CryptoHandshaker, error) {
	if lookup == nil || mgr == nil || mgr.alloc == nil || !p.Network.Addr().Is4() {
		return nil, fmt.Errorf("%w: cần lookup, manager có allocator và dải IPv4", errInvalidSetup)
	}
	return &CryptoHandshaker{
		local: local, lookup: lookup, mgr: mgr,
		guard: crypto.NewMemoryTimestamps(), limiter: limiter, params: p,
	}, nil
}

// SetTimestampGuard thay bộ kiểm chống phát lại timestamp (ví dụ lưu xuống SQLite ở TR-07).
func (h *CryptoHandshaker) SetTimestampGuard(g crypto.TimestampGuard) {
	if g != nil {
		h.guard = g
	}
}

// ConsumeInit xác thực INIT, cấp IP và trả hàm dựng RESP. Mọi lỗi đều để
// router bỏ gói im lặng.
func (h *CryptoHandshaker) ConsumeInit(ctx context.Context, m *protocol.HandshakeInit, from netip.AddrPort) (HandshakeResult, error) {
	var dev DeviceInfo
	// Responder rẻ (vài con trỏ), tạo mỗi lần để lookup mang được ctx; bảng
	// timestamp dùng chung nên chống phát lại vẫn theo thiết bị.
	resp := crypto.NewResponder(h.local, func(pub [32]byte) (string, bool, error) {
		d, err := h.lookup(ctx, pub)
		if errors.Is(err, ErrDeviceNotFound) {
			return "", false, crypto.ErrUnknownPeer
		}
		if err != nil {
			return "", false, err
		}
		dev = d
		return d.ID, d.Enabled && h.mgr.HandshakeAllowed(d.ID), nil
	}, h.guard)

	// Bước 2–3: mac1 rồi giới hạn tốc độ, trước mọi phép DH.
	if err := resp.VerifyInitMAC(m); err != nil {
		return HandshakeResult{}, err
	}
	if h.limiter != nil && !h.limiter.Allow(from.Addr(), h.mgr.now()) {
		return HandshakeResult{}, ErrRateLimited
	}
	p, err := resp.ConsumeInit(m)
	if err != nil {
		return HandshakeResult{}, err
	}
	// Thiết bị đang có phiên (rekey): giữ IP của phiên, dù admin vừa đổi IP tĩnh.
	// IP mới áp dụng ở lần kết nối sau khi phiên này kết thúc.
	want := dev.StaticIP
	if ip, ok := h.mgr.sessionIP(dev.ID); ok {
		want = ip
	}
	vip, err := h.mgr.alloc.Allocate(dev.ID, want)
	if err != nil {
		p.Discard()
		return HandshakeResult{}, fmt.Errorf("cấp IP cho %s: %w", dev.ID, err)
	}
	cfg := protocol.TunnelConfig{
		VirtualIP:        vip,
		PrefixLen:        uint8(h.params.Network.Bits()), // #nosec G115 -- Bits() của prefix IPv4 trong 0..32.
		FullTunnel:       h.params.FullTunnel,
		MTU:              h.params.MTU,
		DNS:              h.params.DNS,
		KeepaliveSeconds: h.params.KeepaliveSeconds,
	}
	return HandshakeResult{
		DeviceID:  dev.ID,
		VirtualIP: vip,
		PeerIndex: p.PeerIndex(),
		Complete: func(localIndex uint32) ([]byte, crypto.SessionKeys, error) {
			msg, keys, err := resp.CreateResponse(p, localIndex, cfg)
			if err != nil {
				return nil, crypto.SessionKeys{}, err
			}
			return protocol.Encode(msg), keys, nil
		},
		Abort: p.Discard,
	}, nil
}
