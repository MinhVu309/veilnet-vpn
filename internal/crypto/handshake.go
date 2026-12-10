package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// Hằng số khởi tạo handshake, theo docs/protocol.md mục 4.1.
const (
	handshakeConstruction = "VeilNet-Noise-IK-25519-ChaChaPoly-SHA256-v1"
	handshakeIdentifier   = "VeilNet v1 UDP VPN"
	mac1Label             = "mac1"
)

// HandshakeTimestampSkew là cửa sổ cho phép của timestamp INIT quanh đồng hồ server.
const HandshakeTimestampSkew = 120 * time.Second

// Lỗi handshake. Server im lặng với mọi lỗi này, chỉ log ở mức debug.
var (
	// ErrBadMAC báo mac1 của gói handshake sai.
	ErrBadMAC = errors.New("bad mac1")
	// ErrUnknownPeer báo khóa công khai tĩnh của client không có trong hệ thống.
	ErrUnknownPeer = errors.New("unknown peer")
	// ErrPeerDisabled báo thiết bị đang bị khóa.
	ErrPeerDisabled = errors.New("peer disabled")
	// ErrReplayedHandshake báo timestamp INIT không lớn hơn timestamp đã nhận của thiết bị.
	ErrReplayedHandshake = errors.New("replayed handshake")
	// ErrBadTimestamp báo timestamp INIT nằm ngoài cửa sổ cho phép quanh đồng hồ server.
	ErrBadTimestamp = errors.New("handshake timestamp out of range")
	// ErrInvalidIndex báo chỉ số phiên bằng 0 hoặc RESP không khớp INIT đang chờ.
	ErrInvalidIndex = errors.New("invalid session index")
	// ErrHandshakeState báo dùng sai trạng thái, ví dụ chưa có INIT hoặc dùng lại Pending.
	ErrHandshakeState = errors.New("invalid handshake state")
)

var zeroNonce [12]byte

func le32(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// tai64n trả timestamp 12 byte: 2^62 + giây Unix (big-endian) rồi nano giây (big-endian).
func tai64n(t time.Time) [protocol.TimestampLen]byte {
	var b [protocol.TimestampLen]byte
	sec := t.Unix()
	if sec < 0 {
		sec = 0
	}
	binary.BigEndian.PutUint64(b[0:8], 1<<62+uint64(sec))       //nolint:gosec // sec đã chặn âm
	binary.BigEndian.PutUint32(b[8:12], uint32(t.Nanosecond())) //nolint:gosec // nano giây nằm trong 0..999999999
	return b
}

// transcript giữ chaining key và hash của bản ghi handshake.
type transcript struct {
	ck [32]byte
	h  [32]byte
}

func newTranscript(serverPub [32]byte) transcript {
	ck := sha256.Sum256([]byte(handshakeConstruction))
	h0 := sha256.Sum256(append(ck[:], handshakeIdentifier...))
	t := transcript{ck: ck, h: h0}
	t.mixHash(serverPub[:])
	return t
}

func (t *transcript) mixHash(parts ...[]byte) {
	hash := sha256.New()
	hash.Write(t.h[:])
	for _, p := range parts {
		hash.Write(p)
	}
	hash.Sum(t.h[:0])
}

// mixKey trộn bí mật DH vào ck và trả khóa AEAD dùng một lần.
func (t *transcript) mixKey(dh *[32]byte) ([32]byte, error) {
	var k [32]byte
	out, err := DeriveKey(dh[:], t.ck[:], nil, 64)
	wipe(dh[:])
	if err != nil {
		return k, err
	}
	copy(t.ck[:], out[:32])
	copy(k[:], out[32:])
	wipe(out)
	return k, nil
}

// mixKeyOnly trộn bí mật DH vào ck và xóa luôn khóa AEAD sinh ra (bước không dùng khóa này).
func (t *transcript) mixKeyOnly(dh *[32]byte) error {
	k, err := t.mixKey(dh)
	wipe(k[:])
	return err
}

// seal mã hóa pt vào dst (độ dài phải đúng len(pt)+16) rồi trộn ciphertext vào h.
func (t *transcript) seal(k *[32]byte, pt, dst []byte) error {
	ct, err := Seal(*k, zeroNonce[:], t.h[:], pt) //nolint:gosec // nonce 0 hợp lệ: mỗi khóa handshake chỉ dùng một lần (protocol.md 4.1)
	wipe(k[:])
	if err != nil {
		return err
	}
	copy(dst, ct)
	t.mixHash(ct)
	return nil
}

func (t *transcript) open(k *[32]byte, ct []byte) ([]byte, error) {
	pt, err := Open(*k, zeroNonce[:], t.h[:], ct)
	wipe(k[:])
	if err != nil {
		return nil, err
	}
	t.mixHash(ct)
	return pt, nil
}

func (t *transcript) wipe() {
	wipe(t.ck[:])
	wipe(t.h[:])
}

// sessionKeys sinh k_i2r, k_r2i từ ck cuối (mục 4.4).
func (t *transcript) sessionKeys(initiator bool, now time.Time) (SessionKeys, error) {
	okm, err := DeriveKey(nil, t.ck[:], nil, 64)
	if err != nil {
		return SessionKeys{}, err
	}
	var i2r, r2i [32]byte
	copy(i2r[:], okm[:32])
	copy(r2i[:], okm[32:])
	wipe(okm)
	if initiator {
		return SessionKeys{Send: i2r, Recv: r2i, CreatedAt: now}, nil
	}
	return SessionKeys{Send: r2i, Recv: i2r, CreatedAt: now}, nil
}

func handshakeMAC1(pub [32]byte, packet []byte) [protocol.MACLen]byte {
	key := sha256.Sum256(append([]byte(mac1Label), pub[:]...))
	mac := hmac.New(sha256.New, key[:])
	mac.Write(packet)
	var out [protocol.MACLen]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func checkMAC1(pub [32]byte, packet []byte, got [protocol.MACLen]byte) error {
	want := handshakeMAC1(pub, packet)
	if !bytesEqualConstantTime(want[:], got[:]) {
		return ErrBadMAC
	}
	return nil
}

// Initiator là phía client của handshake. Mỗi lần CreateInit bắt đầu một lượt mới
// (ephemeral mới); ConsumeResponse hoàn tất lượt gần nhất.
//
// Initiator KHÔNG an toàn khi dùng đồng thời: một goroutine của engine client phải
// gọi CreateInit và ConsumeResponse tuần tự (khác Responder).
type Initiator struct {
	local        KeyPair
	serverPub    [32]byte
	newEphemeral func() (KeyPair, error)
	now          func() time.Time
	pending      *initiatorState
}

type initiatorState struct {
	senderIdx uint32
	ephemeral KeyPair
	t         transcript
}

// NewInitiator tạo phía client với khóa tĩnh local và khóa công khai của server.
func NewInitiator(local KeyPair, serverPub [32]byte) *Initiator {
	return &Initiator{local: local, serverPub: serverPub, newEphemeral: GenerateKeyPair, now: time.Now}
}

func (i *Initiator) discard() {
	if i.pending == nil {
		return
	}
	wipe(i.pending.ephemeral.Private[:])
	i.pending.t.wipe()
	i.pending = nil
}

// SetClock thay đồng hồ dùng cho CreatedAt của khóa phiên (mặc định time.Now),
// để test các ngưỡng thời gian của rekey (VI-07). Gọi trước khi dùng Initiator.
func (i *Initiator) SetClock(now func() time.Time) { i.now = now }

// CreateInit tạo gói HANDSHAKE_INIT. senderIdx phải khác 0. Gọi lại để thử lại
// handshake: mỗi lần dùng ephemeral và timestamp mới.
func (i *Initiator) CreateInit(senderIdx uint32, now time.Time) (*protocol.HandshakeInit, error) {
	if senderIdx == 0 {
		return nil, ErrInvalidIndex
	}
	i.discard()

	eph, err := i.newEphemeral()
	if err != nil {
		return nil, fmt.Errorf("tạo khóa tạm: %w", err)
	}
	t := newTranscript(i.serverPub)
	done := false
	defer func() {
		if !done { // lỗi giữa chừng: không để lại khóa tạm và transcript
			wipe(eph.Private[:])
			t.wipe()
		}
	}()
	t.mixHash(le32(senderIdx))
	t.mixHash(eph.Public[:])

	msg := &protocol.HandshakeInit{SenderIndex: senderIdx, Ephemeral: eph.Public}

	dh, err := X25519SharedSecret(eph.Private, i.serverPub)
	if err != nil {
		return nil, err
	}
	k1, err := t.mixKey(&dh)
	if err != nil {
		return nil, err
	}
	if err := t.seal(&k1, i.local.Public[:], msg.EncStatic[:]); err != nil {
		return nil, err
	}

	dh, err = X25519SharedSecret(i.local.Private, i.serverPub)
	if err != nil {
		return nil, err
	}
	k2, err := t.mixKey(&dh)
	if err != nil {
		return nil, err
	}
	ts := tai64n(now)
	if err := t.seal(&k2, ts[:], msg.EncTimestamp[:]); err != nil {
		return nil, err
	}

	msg.MAC1 = handshakeMAC1(i.serverPub, msg.AppendTo(nil)[:protocol.InitMAC1Offset])
	i.pending = &initiatorState{senderIdx: senderIdx, ephemeral: eph, t: t}
	done = true
	return msg, nil
}

// ConsumeResponse xử lý HANDSHAKE_RESP cho INIT gần nhất. Gói sai chỉ trả lỗi và
// giữ nguyên trạng thái chờ; khi thành công trạng thái bị xóa.
func (i *Initiator) ConsumeResponse(r *protocol.HandshakeResponse) (SessionKeys, protocol.TunnelConfig, error) {
	var zeroKeys SessionKeys
	var zeroCfg protocol.TunnelConfig
	p := i.pending
	if p == nil {
		return zeroKeys, zeroCfg, ErrHandshakeState
	}
	if r.ReceiverIndex != p.senderIdx {
		return zeroKeys, zeroCfg, ErrInvalidIndex
	}
	if err := checkMAC1(i.local.Public, r.AppendTo(nil)[:protocol.RespMAC1Offset], r.MAC1); err != nil {
		return zeroKeys, zeroCfg, err
	}

	if r.SenderIndex == 0 {
		return zeroKeys, zeroCfg, ErrInvalidIndex
	}

	t := p.t // bản sao: lỗi giữa chừng không làm hỏng trạng thái chờ
	defer t.wipe()
	t.mixHash(le32(r.SenderIndex), le32(r.ReceiverIndex))
	t.mixHash(r.Ephemeral[:])

	dh, err := X25519SharedSecret(p.ephemeral.Private, r.Ephemeral)
	if err != nil {
		return zeroKeys, zeroCfg, err
	}
	if err := t.mixKeyOnly(&dh); err != nil {
		return zeroKeys, zeroCfg, err
	}
	dh, err = X25519SharedSecret(i.local.Private, r.Ephemeral)
	if err != nil {
		return zeroKeys, zeroCfg, err
	}
	k3, err := t.mixKey(&dh)
	if err != nil {
		return zeroKeys, zeroCfg, err
	}
	plain, err := t.open(&k3, r.EncConfig[:])
	if err != nil {
		return zeroKeys, zeroCfg, err
	}
	var cfg protocol.TunnelConfig
	if err := cfg.UnmarshalBinary(plain); err != nil {
		return zeroKeys, zeroCfg, err
	}
	keys, err := t.sessionKeys(true, i.now())
	if err != nil {
		return zeroKeys, zeroCfg, err
	}
	i.discard()
	return keys, cfg, nil
}

// TimestampGuard giữ timestamp INIT mới nhất theo thiết bị và kiểm chống phát lại.
type TimestampGuard interface {
	// Advance kiểm timestamp rồi ghi nó thành mới nhất của thiết bị, nguyên tử theo từng thiết bị.
	Advance(deviceID string, ts [protocol.TimestampLen]byte, now time.Time) error
}

// MemoryTimestamps là TimestampGuard trong bộ nhớ, sống suốt tiến trình và độc lập với phiên.
type MemoryTimestamps struct {
	mu   sync.Mutex
	last map[string][protocol.TimestampLen]byte
}

// NewMemoryTimestamps tạo bảng timestamp rỗng.
func NewMemoryTimestamps() *MemoryTimestamps {
	return &MemoryTimestamps{last: make(map[string][protocol.TimestampLen]byte)}
}

// Advance thực hiện bước 7 của mục 4.5: chặn timestamp quá xa trong tương lai,
// yêu cầu lớn hơn timestamp trước của thiết bị, hoặc nằm trong ±120 s nếu chưa có timestamp trước.
func (m *MemoryTimestamps) Advance(deviceID string, ts [protocol.TimestampLen]byte, now time.Time) error {
	upper := tai64n(now.Add(HandshakeTimestampSkew))
	if bytes.Compare(ts[:], upper[:]) > 0 {
		return ErrBadTimestamp
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.last[deviceID]; ok {
		if bytes.Compare(ts[:], prev[:]) <= 0 {
			return ErrReplayedHandshake
		}
	} else {
		lower := tai64n(now.Add(-HandshakeTimestampSkew))
		if bytes.Compare(ts[:], lower[:]) < 0 {
			return ErrBadTimestamp
		}
	}
	m.last[deviceID] = ts
	return nil
}

// PeerLookup tra thiết bị theo khóa công khai tĩnh. Không có thì trả ErrUnknownPeer.
type PeerLookup func(pub [32]byte) (deviceID string, enabled bool, err error)

// Pending là kết quả ConsumeInit: INIT đã xác thực, chờ CreateResponse.
type Pending struct {
	// DeviceID là thiết bị tra được từ khóa tĩnh của client.
	DeviceID string
	// ClientPublic là khóa công khai tĩnh của client.
	ClientPublic [32]byte
	// Timestamp là TAI64N trong INIT.
	Timestamp [protocol.TimestampLen]byte

	clientIdx uint32
	ephemeral [32]byte
	t         transcript
	used      bool
}

// PeerIndex trả sender_idx mà client chọn trong INIT (receiver_idx của RESP).
func (p *Pending) PeerIndex() uint32 { return p.clientIdx }

// Discard hủy một Pending sẽ không dùng nữa, ví dụ server bỏ ngang sau ConsumeInit vì hết IP:
// xóa transcript khỏi bộ nhớ và chặn CreateResponse về sau. Gọi nhiều lần vẫn an toàn.
func (p *Pending) Discard() {
	p.t.wipe()
	p.used = true
}

// Responder là phía server của handshake. An toàn khi dùng đồng thời.
type Responder struct {
	local        KeyPair
	lookup       PeerLookup
	guard        TimestampGuard
	now          func() time.Time
	newEphemeral func() (KeyPair, error)
}

// NewResponder tạo phía server với khóa tĩnh local, hàm tra thiết bị và bảng timestamp.
func NewResponder(local KeyPair, lookup PeerLookup, guard TimestampGuard) *Responder {
	return &Responder{local: local, lookup: lookup, guard: guard, now: time.Now, newEphemeral: GenerateKeyPair}
}

// VerifyInitMAC chỉ kiểm mac1 của INIT. Server gọi bước này trước khi giới hạn tốc độ
// theo IP nguồn, rồi mới gọi ConsumeInit (mục 4.5).
func (r *Responder) VerifyInitMAC(m *protocol.HandshakeInit) error {
	return checkMAC1(r.local.Public, m.AppendTo(nil)[:protocol.InitMAC1Offset], m.MAC1)
}

// ConsumeInit xác thực INIT theo thứ tự của mục 4.5 (mac1, giải khóa tĩnh, tra thiết bị,
// giải timestamp, ghi timestamp). Mọi lỗi đều nên được server bỏ im lặng.
func (r *Responder) ConsumeInit(m *protocol.HandshakeInit) (*Pending, error) {
	if err := r.VerifyInitMAC(m); err != nil {
		return nil, err
	}
	if m.SenderIndex == 0 {
		return nil, ErrInvalidIndex
	}
	t := newTranscript(r.local.Public)
	ok := false
	defer func() {
		if !ok { // lỗi giữa chừng: không để lại ck, h
			t.wipe()
		}
	}()
	t.mixHash(le32(m.SenderIndex))
	t.mixHash(m.Ephemeral[:])

	dh, err := X25519SharedSecret(r.local.Private, m.Ephemeral)
	if err != nil {
		return nil, err
	}
	k1, err := t.mixKey(&dh)
	if err != nil {
		return nil, err
	}
	clientPub, err := t.open(&k1, m.EncStatic[:])
	if err != nil {
		return nil, err
	}
	var cPub [32]byte
	copy(cPub[:], clientPub)

	deviceID, enabled, err := r.lookup(cPub)
	if err != nil {
		if errors.Is(err, ErrUnknownPeer) {
			return nil, err
		}
		return nil, fmt.Errorf("tra thiết bị: %w", err)
	}
	if !enabled {
		return nil, ErrPeerDisabled
	}

	dh, err = X25519SharedSecret(r.local.Private, cPub)
	if err != nil {
		return nil, err
	}
	k2, err := t.mixKey(&dh)
	if err != nil {
		return nil, err
	}
	tsBytes, err := t.open(&k2, m.EncTimestamp[:])
	if err != nil {
		return nil, err
	}
	var ts [protocol.TimestampLen]byte
	copy(ts[:], tsBytes)
	if err := r.guard.Advance(deviceID, ts, r.now()); err != nil {
		return nil, err
	}

	ok = true
	return &Pending{
		DeviceID:     deviceID,
		ClientPublic: cPub,
		Timestamp:    ts,
		clientIdx:    m.SenderIndex,
		ephemeral:    m.Ephemeral,
		t:            t,
	}, nil
}

// CreateResponse tạo HANDSHAKE_RESP và khóa phiên phía server. senderIdx phải khác 0.
// Mỗi Pending chỉ dùng được một lần.
func (r *Responder) CreateResponse(p *Pending, senderIdx uint32, cfg protocol.TunnelConfig) (*protocol.HandshakeResponse, SessionKeys, error) {
	var zeroKeys SessionKeys
	if p == nil || p.used {
		return nil, zeroKeys, ErrHandshakeState
	}
	if senderIdx == 0 {
		return nil, zeroKeys, ErrInvalidIndex
	}
	cfgBytes, err := cfg.MarshalBinary()
	if err != nil {
		return nil, zeroKeys, err
	}
	eph, err := r.newEphemeral()
	if err != nil {
		return nil, zeroKeys, fmt.Errorf("tạo khóa tạm: %w", err)
	}
	defer wipe(eph.Private[:])

	t := p.t
	defer t.wipe()
	t.mixHash(le32(senderIdx), le32(p.clientIdx))
	t.mixHash(eph.Public[:])

	dh, err := X25519SharedSecret(eph.Private, p.ephemeral)
	if err != nil {
		return nil, zeroKeys, err
	}
	if err := t.mixKeyOnly(&dh); err != nil {
		return nil, zeroKeys, err
	}
	dh, err = X25519SharedSecret(eph.Private, p.ClientPublic)
	if err != nil {
		return nil, zeroKeys, err
	}
	k3, err := t.mixKey(&dh)
	if err != nil {
		return nil, zeroKeys, err
	}

	msg := &protocol.HandshakeResponse{SenderIndex: senderIdx, ReceiverIndex: p.clientIdx, Ephemeral: eph.Public}
	if err := t.seal(&k3, cfgBytes, msg.EncConfig[:]); err != nil {
		return nil, zeroKeys, err
	}
	keys, err := t.sessionKeys(false, r.now())
	if err != nil {
		return nil, zeroKeys, err
	}
	msg.MAC1 = handshakeMAC1(p.ClientPublic, msg.AppendTo(nil)[:protocol.RespMAC1Offset])
	p.used = true
	p.t.wipe()
	return msg, keys, nil
}
