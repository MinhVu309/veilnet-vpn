package server

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

// Lỗi của bảng phiên.
var (
	ErrNoSession  = errors.New("server: thiết bị không có phiên")
	ErrIPConflict = errors.New("server: IP ảo đang thuộc thiết bị khác")
)

// Keypair là khóa của MỘT lần handshake: chỉ số cục bộ (receiver_idx client
// ghi vào gói DATA gửi tới server), chỉ số của client và Cipher.
type Keypair struct {
	LocalIndex uint32 // byIndex trỏ vào đây
	PeerIndex  uint32 // receiver_idx server ghi vào gói DATA gửi client
	Cipher     crypto.Cipher
	// CreatedAt là lúc server cài keypair (InstallNext/InstallReserved theo
	// đồng hồ của Manager), dùng để so với REJECT_AFTER_TIME. Server dựng
	// khóa ngay trước khi cài nên mốc này trễ hơn SessionKeys.CreatedAt không
	// đáng kể, nhưng theo đồng hồ tiêm được nên test được.
	CreatedAt time.Time

	sess     *Session
	lastRecv atomic.Int64 // unix nano của gói DATA hợp lệ gần nhất
}

// Expired cho biết khóa đã quá REJECT_AFTER_TIME tại now: không Seal, không
// Open bằng nó nữa (docs/protocol.md mục 5).
func (kp *Keypair) Expired(now time.Time) bool {
	return crypto.KeyExpired(kp.CreatedAt, now)
}

// Session là trạng thái của một thiết bị: tối đa một keypair current, một
// previous và một next (docs/protocol.md mục 4.4). Các trường con trỏ keypair
// chỉ đọc/ghi khi giữ khóa của Table; bộ đếm và endpoint dùng atomic.
type Session struct {
	DeviceID  string
	VirtualIP netip.Addr

	current, previous, next *Keypair

	endpoint      atomic.Pointer[netip.AddrPort]
	connectedAt   time.Time // lần xác nhận khóa đầu tiên; zero khi chưa có current
	lastHandshake time.Time
	recordID      int64 // id phiên trong store, 0 nếu chưa ghi

	rxBytes, txBytes atomic.Uint64
}

// Endpoint trả địa chỉ UDP học từ gói DATA đã xác thực gần nhất.
func (s *Session) Endpoint() (netip.AddrPort, bool) {
	if p := s.endpoint.Load(); p != nil {
		return *p, true
	}
	return netip.AddrPort{}, false
}

// AddRx cộng số byte gói IP nhận từ client.
func (s *Session) AddRx(n int) { s.rxBytes.Add(uint64(n)) } // #nosec G115 -- n là độ dài gói, không âm.

// AddTx cộng số byte gói IP gửi tới client.
func (s *Session) AddTx(n int) { s.txBytes.Add(uint64(n)) } // #nosec G115 -- n là độ dài gói, không âm.

// Table là bảng phiên: byIndex (receiver_idx → keypair) cho gói từ UDP vào,
// byIP (IP ảo → phiên đã xác nhận khóa) cho gói từ TUN ra.
type Table struct {
	mu       sync.RWMutex
	byIndex  map[uint32]*Keypair
	byIP     map[netip.Addr]*Session
	byDevice map[string]*Session
	reserved map[uint32]struct{} // chỉ số đã giữ cho handshake đang dựng RESP
	randU32  func() uint32
}

// NewTable tạo bảng phiên rỗng.
func NewTable() *Table {
	return &Table{
		byIndex:  make(map[uint32]*Keypair),
		byIP:     make(map[netip.Addr]*Session),
		byDevice: make(map[string]*Session),
		reserved: make(map[uint32]struct{}),
		randU32:  randomIndex,
	}
}

func randomIndex() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read không trả lỗi từ Go 1.24.
	return binary.LittleEndian.Uint32(b[:])
}

// newIndexLocked chọn chỉ số ngẫu nhiên khác 0 chưa dùng. Gọi khi giữ mu.
func (t *Table) newIndexLocked() uint32 {
	for {
		idx := t.randU32()
		_, used := t.byIndex[idx]
		_, held := t.reserved[idx]
		if idx != 0 && !used && !held {
			return idx
		}
	}
}

// InstallNext tạo keypair "next" cho thiết bị sau một handshake hợp lệ và trả
// keypair đó (LocalIndex dùng làm sender_idx của RESP). next cũ (nếu có) bị
// thay. byIP và endpoint chưa đổi tới khi Confirm.
func (t *Table) InstallNext(deviceID string, vip netip.Addr, peerIndex uint32, c crypto.Cipher, now time.Time) (*Keypair, error) {
	return t.InstallReserved(0, deviceID, vip, peerIndex, c, now)
}

// Reserve giữ trước một chỉ số cục bộ cho handshake: khóa phiên phụ thuộc
// sender_idx của RESP nên phải biết chỉ số trước khi dựng RESP. Gói DATA tới
// chỉ số đang giữ không khớp phiên nào. Dùng xong gọi InstallReserved hoặc
// Unreserve.
func (t *Table) Reserve() uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	idx := t.newIndexLocked()
	t.reserved[idx] = struct{}{}
	return idx
}

// Unreserve trả lại chỉ số đã giữ mà không dùng.
func (t *Table) Unreserve(idx uint32) {
	t.mu.Lock()
	delete(t.reserved, idx)
	t.mu.Unlock()
}

// InstallReserved như InstallNext nhưng dùng chỉ số idx đã Reserve (idx = 0
// thì chọn chỉ số mới). Lỗi thì idx vẫn còn giữ, người gọi phải Unreserve.
func (t *Table) InstallReserved(idx uint32, deviceID string, vip netip.Addr, peerIndex uint32, c crypto.Cipher, now time.Time) (*Keypair, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.byIP[vip]; ok && s.DeviceID != deviceID {
		return nil, fmt.Errorf("%w: %s", ErrIPConflict, vip)
	}
	s := t.byDevice[deviceID]
	if s == nil {
		s = &Session{DeviceID: deviceID, VirtualIP: vip}
		t.byDevice[deviceID] = s
	}
	s.VirtualIP = vip
	if s.next != nil {
		delete(t.byIndex, s.next.LocalIndex)
	}
	if idx == 0 {
		idx = t.newIndexLocked()
	}
	delete(t.reserved, idx)
	kp := &Keypair{LocalIndex: idx, PeerIndex: peerIndex, Cipher: c, CreatedAt: now, sess: s}
	kp.lastRecv.Store(now.UnixNano())
	s.next = kp
	s.lastHandshake = now
	t.byIndex[kp.LocalIndex] = kp
	return kp, nil
}

// Lookup trả keypair theo receiver_idx của gói DATA.
func (t *Table) Lookup(idx uint32) (*Keypair, *Session, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	kp, ok := t.byIndex[idx]
	if !ok {
		return nil, nil, false
	}
	return kp, kp.sess, true
}

// Route trả phiên đã xác nhận và keypair current cho IP ảo đích.
func (t *Table) Route(dst netip.Addr) (*Session, *Keypair, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.byIP[dst]
	if !ok || s.current == nil {
		return nil, nil, false
	}
	return s, s.current, true
}

// Confirm gọi sau khi kp mở được một gói DATA đến từ from: cập nhật endpoint
// (roaming) và thời điểm nhận. Nếu kp là next thì xoay next → current →
// previous (mục 4.4). first = true khi đây là lần đầu thiết bị có current.
func (t *Table) Confirm(kp *Keypair, from netip.AddrPort, now time.Time) (first bool) {
	kp.lastRecv.Store(now.UnixNano())
	s := kp.sess
	if old := s.endpoint.Load(); old == nil || *old != from {
		ep := from
		s.endpoint.Store(&ep)
	}
	t.mu.RLock()
	isNext := s.next == kp
	t.mu.RUnlock()
	if !isNext {
		return false
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if s.next != kp || t.byDevice[s.DeviceID] != s {
		return false // đã xoay hoặc bị hủy trong lúc chờ khóa
	}
	if s.previous != nil {
		delete(t.byIndex, s.previous.LocalIndex)
	}
	s.previous, s.current, s.next = s.current, kp, nil
	t.byIP[s.VirtualIP] = s
	if s.connectedAt.IsZero() {
		s.connectedAt = now
		return true
	}
	return false
}

// SetRecordID lưu id phiên trong store để ghi RecordSessionEnd sau này.
func (t *Table) SetRecordID(s *Session, id int64) {
	t.mu.Lock()
	s.recordID = id
	t.mu.Unlock()
}

// Remove xóa thiết bị khỏi bảng và trả phiên đã xóa.
func (t *Table) Remove(deviceID string) (*Session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.byDevice[deviceID]
	if !ok {
		return nil, false
	}
	t.removeLocked(s)
	return s, true
}

func (t *Table) removeLocked(s *Session) {
	for _, kp := range []*Keypair{s.current, s.previous, s.next} {
		if kp != nil {
			delete(t.byIndex, kp.LocalIndex)
		}
	}
	if t.byIP[s.VirtualIP] == s {
		delete(t.byIP, s.VirtualIP)
	}
	delete(t.byDevice, s.DeviceID)
}

// Expire hủy keypair không nhận được gói hợp lệ nào trong timeout hoặc đã
// quá REJECT_AFTER_TIME tính từ CreatedAt (áp cho cả current, previous, next).
// Thiết bị không còn current lẫn next bị xóa hẳn và được trả về để giải phóng
// IP. Chỉ client khởi tạo rekey: client đúng giao thức đã rekey ở 120 s nên
// tới 180 s đã có current mới; không rekey thì mất phiên như timeout.
func (t *Table) Expire(now time.Time, timeout time.Duration) []*Session {
	deadline := now.Add(-timeout).UnixNano()
	dead := func(kp *Keypair) bool {
		return kp != nil && (kp.lastRecv.Load() < deadline || kp.Expired(now))
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var gone []*Session
	for _, s := range t.byDevice {
		if dead(s.next) {
			delete(t.byIndex, s.next.LocalIndex)
			s.next = nil
		}
		// Khóa cũ giữ lại sau rekey để nhận gói đến trễ; im lặng quá hạn
		// hoặc quá REJECT_AFTER_TIME thì bỏ.
		if dead(s.previous) {
			delete(t.byIndex, s.previous.LocalIndex)
			s.previous = nil
		}
		if dead(s.current) {
			delete(t.byIndex, s.current.LocalIndex)
			s.current = nil
		}
		if s.current == nil && s.next == nil {
			t.removeLocked(s)
			gone = append(gone, s)
		}
	}
	return gone
}

// info chụp thông tin phiên cho admin. Gọi khi giữ mu.
func (s *Session) info() SessionInfo {
	si := SessionInfo{
		DeviceID:      s.DeviceID,
		VirtualIP:     s.VirtualIP,
		ConnectedAt:   s.connectedAt,
		LastHandshake: s.lastHandshake,
		RxBytes:       s.rxBytes.Load(),
		TxBytes:       s.txBytes.Load(),
	}
	if ep, ok := s.Endpoint(); ok {
		si.Endpoint = ep.String()
	}
	return si
}
