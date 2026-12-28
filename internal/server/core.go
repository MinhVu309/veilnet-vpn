package server

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

// SessionInfo là thông tin một phiên cho admin API (CONVENTIONS mục 4).
type SessionInfo struct {
	DeviceID         string
	VirtualIP        netip.Addr
	Endpoint         string
	ConnectedAt      time.Time
	LastHandshake    time.Time
	RxBytes, TxBytes uint64
}

// Core là API admin gọi vào server (CONVENTIONS mục 4).
type Core interface {
	ListSessions() []SessionInfo
	Kick(deviceID, reason string) error  // hủy phiên, client có thể kết nối lại
	DisableDevice(deviceID string) error // hủy phiên + từ chối handshake sau đó
	EnableDevice(deviceID string) error  // gỡ chặn của DisableDevice (admin bật lại)
}

// DefaultSessionTimeout là SESSION_TIMEOUT mặc định (docs/protocol.md mục 5).
const DefaultSessionTimeout = 60 * time.Second

// recordTimeout giới hạn thời gian một lần ghi lịch sử phiên vào store.
const recordTimeout = 2 * time.Second

// Manager giữ bảng phiên, cài Core và ghi lịch sử phiên. Alloc và Recorder có
// thể nil (khi chưa có ipam/store thật); khi đó bỏ qua bước tương ứng.
type Manager struct {
	Table *Table
	// SessionTimeout: keypair không nhận gói hợp lệ nào lâu hơn thì bị hủy.
	// Đặt trước khi chạy; <= 0 thì tắt vòng quét.
	SessionTimeout time.Duration
	// ExpiryInterval là chu kỳ quét; 0 = SessionTimeout/4 (tối thiểu 1 s).
	ExpiryInterval time.Duration

	alloc    Allocator
	recorder SessionRecorder
	log      *slog.Logger
	now      func() time.Time

	mu       sync.RWMutex
	disabled map[string]struct{}
	// onClose được gọi (ngoài khóa) trước khi phiên bị hủy chủ động (kick,
	// disable), để router gửi DISCONNECT tới client. Có thể nil.
	onClose func(s *Session, kp *Keypair)
}

var _ Core = (*Manager)(nil)

// NewManager tạo Manager với bảng phiên rỗng.
func NewManager(alloc Allocator, recorder SessionRecorder, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Manager{
		Table:          NewTable(),
		SessionTimeout: DefaultSessionTimeout,
		now:            time.Now,
		alloc:          alloc,
		recorder:       recorder,
		log:            log,
		disabled:       make(map[string]struct{}),
	}
}

// SetCloseHook đặt hàm gọi trước khi phiên bị hủy chủ động.
func (m *Manager) SetCloseHook(fn func(s *Session, kp *Keypair)) {
	m.mu.Lock()
	m.onClose = fn
	m.mu.Unlock()
}

// ListSessions trả các phiên đã xác nhận khóa, sắp theo IP ảo.
func (m *Manager) ListSessions() []SessionInfo {
	t := m.Table
	t.mu.RLock()
	out := make([]SessionInfo, 0, len(t.byDevice))
	for _, s := range t.byDevice {
		if !s.connectedAt.IsZero() {
			out = append(out, s.info())
		}
	}
	t.mu.RUnlock()
	slices.SortFunc(out, func(a, b SessionInfo) int {
		return cmp.Or(a.VirtualIP.Compare(b.VirtualIP), cmp.Compare(a.DeviceID, b.DeviceID))
	})
	return out
}

// Kick hủy phiên của thiết bị ngay; client có thể handshake lại.
func (m *Manager) Kick(deviceID, reason string) error {
	if reason == "" {
		reason = ReasonKick
	}
	if !m.close(deviceID, reason, true) {
		return ErrNoSession
	}
	return nil
}

// DisableDevice từ chối mọi handshake sau này của thiết bị và hủy phiên đang
// có. Không lỗi nếu thiết bị đang không kết nối.
func (m *Manager) DisableDevice(deviceID string) error {
	if deviceID == "" {
		return errors.New("server: deviceID rỗng")
	}
	m.mu.Lock()
	m.disabled[deviceID] = struct{}{}
	m.mu.Unlock()
	m.close(deviceID, ReasonDisabled, true)
	return nil
}

// EnableDevice gỡ chặn do DisableDevice (admin bật lại thiết bị). Thiết bị
// chưa bị chặn thì không làm gì. Handshake sau đó vẫn phải qua store
// (thiết bị và user đều enabled).
func (m *Manager) EnableDevice(deviceID string) error {
	if deviceID == "" {
		return errors.New("server: deviceID rỗng")
	}
	m.mu.Lock()
	delete(m.disabled, deviceID)
	m.mu.Unlock()
	return nil
}

// ErrDeviceDisabled: thiết bị đã bị DisableDevice, không được tạo phiên.
var ErrDeviceDisabled = errors.New("server: thiết bị bị khóa")

// InstallNext tạo keypair next cho thiết bị sau handshake hợp lệ, nhưng từ
// chối nếu thiết bị bị khóa. Kiểm và tạo diễn ra dưới cùng một khóa đọc, còn
// DisableDevice đặt cờ dưới khóa ghi rồi mới hủy phiên: nên một handshake chạy
// song song với DisableDevice hoặc bị từ chối, hoặc tạo phiên trước rồi bị
// DisableDevice hủy ngay sau đó; không có phiên nào sống sót (VU-11).
func (m *Manager) InstallNext(deviceID string, vip netip.Addr, peerIndex uint32, c crypto.Cipher) (*Keypair, error) {
	return m.InstallReserved(0, deviceID, vip, peerIndex, c)
}

// InstallReserved như InstallNext nhưng dùng chỉ số đã Table.Reserve.
func (m *Manager) InstallReserved(idx uint32, deviceID string, vip netip.Addr, peerIndex uint32, c crypto.Cipher) (*Keypair, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, off := m.disabled[deviceID]; off {
		return nil, ErrDeviceDisabled
	}
	return m.Table.InstallReserved(idx, deviceID, vip, peerIndex, c, m.now())
}

// abortHandshake dọn sau một handshake bỏ ngang: trả IP đã cấp nếu thiết bị
// chưa có phiên nào (đang có phiên thì IP vẫn thuộc phiên đó).
func (m *Manager) abortHandshake(deviceID string) {
	if m.alloc == nil {
		return
	}
	m.Table.mu.RLock()
	_, live := m.Table.byDevice[deviceID]
	m.Table.mu.RUnlock()
	if !live {
		m.alloc.Release(deviceID)
	}
}

// sessionIP trả IP ảo của phiên đang có trong bảng, kể cả phiên chưa xác nhận khóa.
func (m *Manager) sessionIP(deviceID string) (netip.Addr, bool) {
	m.Table.mu.RLock()
	defer m.Table.mu.RUnlock()
	s, ok := m.Table.byDevice[deviceID]
	if !ok {
		return netip.Addr{}, false
	}
	return s.VirtualIP, true
}

// HandshakeAllowed báo thiết bị có được handshake không. Handshaker phải gọi
// trước khi cấp IP (bước 5 của docs/protocol.md mục 4.5).
func (m *Manager) HandshakeAllowed(deviceID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, off := m.disabled[deviceID]
	return !off
}

// Confirmed gọi khi Table.Confirm báo lần đầu thiết bị có khóa current: ghi
// RecordSessionStart.
func (m *Manager) Confirmed(s *Session) {
	if m.recorder == nil {
		return
	}
	ep, _ := s.Endpoint()
	ctx, cancel := context.WithTimeout(context.Background(), recordTimeout)
	defer cancel()
	id, err := m.recorder.RecordSessionStart(ctx, s.DeviceID, ep.String(), s.VirtualIP)
	if err != nil {
		m.log.Warn("ghi bắt đầu phiên lỗi", "device", s.DeviceID, "err", err)
		return
	}
	m.Table.SetRecordID(s, id)
}

// Disconnect hủy phiên khi client gửi DISCONNECT (không gửi lại gì).
func (m *Manager) Disconnect(deviceID string) {
	m.close(deviceID, ReasonDisconnect, false)
}

// Expire hủy phiên quá hạn (im lặng quá timeout hoặc chỉ còn khóa quá
// REJECT_AFTER_TIME) và giải phóng tài nguyên. RunExpiry gọi định kỳ.
func (m *Manager) Expire(now time.Time, timeout time.Duration) int {
	gone := m.Table.Expire(now, timeout)
	for _, s := range gone {
		m.finish(s, ReasonTimeout)
	}
	return len(gone)
}

// RunExpiry quét định kỳ và hủy phiên quá SessionTimeout (VU-10) tới khi ctx
// bị hủy. Luôn trả nil.
func (m *Manager) RunExpiry(ctx context.Context) error {
	timeout := m.SessionTimeout
	if timeout <= 0 {
		<-ctx.Done()
		return nil
	}
	every := m.ExpiryInterval
	if every <= 0 {
		every = max(timeout/4, time.Second)
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			m.Expire(m.now(), timeout)
		}
	}
}

// Shutdown hủy mọi phiên khi server dừng.
func (m *Manager) Shutdown() {
	t := m.Table
	t.mu.Lock()
	all := make([]*Session, 0, len(t.byDevice))
	for _, s := range t.byDevice {
		all = append(all, s)
	}
	for _, s := range all {
		t.removeLocked(s)
	}
	t.mu.Unlock()
	for _, s := range all {
		m.finish(s, ReasonShutdown)
	}
}

func (m *Manager) close(deviceID, reason string, notify bool) bool {
	if notify {
		m.mu.RLock()
		hook := m.onClose
		m.mu.RUnlock()
		if hook != nil {
			if s, kp, ok := m.current(deviceID); ok {
				hook(s, kp)
			}
		}
	}
	s, ok := m.Table.Remove(deviceID)
	if !ok {
		return false
	}
	m.finish(s, reason)
	return true
}

func (m *Manager) current(deviceID string) (*Session, *Keypair, bool) {
	t := m.Table
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.byDevice[deviceID]
	if !ok || s.current == nil {
		return nil, nil, false
	}
	return s, s.current, true
}

// finish giải phóng IP và ghi kết thúc phiên cho phiên đã rời bảng.
func (m *Manager) finish(s *Session, reason string) {
	if m.alloc != nil {
		m.alloc.Release(s.DeviceID)
	}
	m.Table.mu.RLock()
	id := s.recordID
	m.Table.mu.RUnlock()
	m.log.Info("hủy phiên", "device", s.DeviceID, "ip", s.VirtualIP, "reason", reason)
	if m.recorder == nil || id == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), recordTimeout)
	defer cancel()
	if err := m.recorder.RecordSessionEnd(ctx, id, s.rxBytes.Load(), s.txBytes.Load(), reason); err != nil {
		m.log.Warn("ghi kết thúc phiên lỗi", "device", s.DeviceID, "err", err)
	}
}
