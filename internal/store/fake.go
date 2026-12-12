package store

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// FakeStore cài đặt DeviceStore trên RAM phục vụ tích hợp sớm và kiểm thử đơn vị.
type FakeStore struct {
	mu         sync.RWMutex
	users      map[string]User
	devices    map[string]DeviceRecord
	byPubKey   map[[32]byte]string
	sessions   map[int64]SessionRecord
	nextSessID int64
}

var _ DeviceStore = (*FakeStore)(nil)

// NewFakeStore khởi tạo một FakeStore rỗng trong bộ nhớ.
func NewFakeStore() *FakeStore {
	return &FakeStore{
		users:      make(map[string]User),
		devices:    make(map[string]DeviceRecord),
		byPubKey:   make(map[[32]byte]string),
		sessions:   make(map[int64]SessionRecord),
		nextSessID: 1,
	}
}

// PutUser thêm hoặc cập nhật người dùng trong FakeStore.
func (f *FakeStore) PutUser(u User) error {
	if u.ID == "" || u.FullName == "" || u.Email == "" {
		return fmt.Errorf("%w: user id, full_name, and email are required", ErrInvalidInput)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	for id, existing := range f.users {
		if id != u.ID && existing.Email == u.Email {
			return fmt.Errorf("%w: duplicate email %q", ErrConflict, u.Email)
		}
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	f.users[u.ID] = u
	return nil
}

// DeleteUser xóa người dùng và xóa cascade các thiết bị thuộc người dùng đó.
func (f *FakeStore) DeleteUser(userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.users[userID]; !ok {
		return ErrNotFound
	}
	delete(f.users, userID)
	for id, dev := range f.devices {
		if dev.UserID == userID {
			delete(f.byPubKey, dev.PublicKey)
			delete(f.devices, id)
		}
	}
	return nil
}

// PutDevice thêm hoặc cập nhật thiết bị trong FakeStore với ràng buộc khớp SQLiteStore:
// trả về ErrNotFound nếu UserID không tồn tại, ErrConflict nếu trùng PublicKey hoặc StaticIP.
func (f *FakeStore) PutDevice(d DeviceRecord) error {
	if d.ID == "" || d.UserID == "" || d.Name == "" {
		return fmt.Errorf("%w: device id, user_id, and name are required", ErrInvalidInput)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, userExists := f.users[d.UserID]; !userExists {
		return fmt.Errorf("%w: user %q not found", ErrNotFound, d.UserID)
	}
	if ownerID, dupPub := f.byPubKey[d.PublicKey]; dupPub && ownerID != d.ID {
		return fmt.Errorf("%w: duplicate public key", ErrConflict)
	}
	if d.StaticIP.IsValid() {
		normIP := d.StaticIP.Unmap()
		d.StaticIP = normIP
		for id, existing := range f.devices {
			if id != d.ID && existing.StaticIP.IsValid() && existing.StaticIP.Unmap() == normIP {
				return fmt.Errorf("%w: duplicate static ip %s", ErrConflict, normIP)
			}
		}
	}

	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	cloned := cloneDeviceRecord(d)

	if old, ok := f.devices[cloned.ID]; ok && old.PublicKey != cloned.PublicKey {
		delete(f.byPubKey, old.PublicKey)
	}
	f.devices[cloned.ID] = cloned
	f.byPubKey[cloned.PublicKey] = cloned.ID
	return nil
}

// GetDeviceByPublicKey trả về thiết bị khớp với khóa công khai pub; trả về ErrNotFound nếu không tìm thấy.
// Nếu thiết bị hoặc người dùng sở hữu bị vô hiệu hóa thì Enabled trả về false.
func (f *FakeStore) GetDeviceByPublicKey(ctx context.Context, pub [32]byte) (Device, error) {
	if err := ctx.Err(); err != nil {
		return Device{}, err
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	devID, ok := f.byPubKey[pub]
	if !ok {
		return Device{}, ErrNotFound
	}
	rec, ok := f.devices[devID]
	if !ok {
		return Device{}, ErrNotFound
	}
	u, userExists := f.users[rec.UserID]
	if !userExists {
		return Device{}, ErrNotFound
	}

	return Device{
		ID:        rec.ID,
		UserID:    rec.UserID,
		Name:      rec.Name,
		PublicKey: rec.PublicKey,
		StaticIP:  rec.StaticIP,
		Enabled:   rec.Enabled && u.Enabled,
	}, nil
}

// RecordSessionStart ghi nhận một phiên VPN mới trong bộ nhớ và trả về mã phiên.
func (f *FakeStore) RecordSessionStart(ctx context.Context, deviceID, endpoint string, ip netip.Addr) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	dev, ok := f.devices[deviceID]
	if !ok {
		return 0, ErrNotFound
	}

	now := time.Now().UTC()
	id := f.nextSessID
	f.nextSessID++

	f.sessions[id] = SessionRecord{
		ID:        id,
		DeviceID:  deviceID,
		Endpoint:  endpoint,
		VirtualIP: ip,
		StartedAt: now,
	}
	dev.LastSeenAt = &now
	f.devices[deviceID] = dev
	return id, nil
}

// RecordSessionEnd cập nhật trạng thái kết thúc cho phiên đã tồn tại.
func (f *FakeStore) RecordSessionEnd(ctx context.Context, sessionID int64, rx, tx uint64, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	sess, ok := f.sessions[sessionID]
	if !ok {
		return ErrNotFound
	}
	now := time.Now().UTC()
	sess.EndedAt = &now
	sess.RxBytes = rx
	sess.TxBytes = tx
	sess.EndReason = reason
	f.sessions[sessionID] = sess
	return nil
}

// GetSession trả về bản sao của phiên theo ID phục vụ kiểm thử.
func (f *FakeStore) GetSession(sessionID int64) (SessionRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	sess, ok := f.sessions[sessionID]
	if !ok {
		return SessionRecord{}, false
	}
	if sess.EndedAt != nil {
		t := *sess.EndedAt
		sess.EndedAt = &t
	}
	return sess, true
}

func cloneDeviceRecord(d DeviceRecord) DeviceRecord {
	d.LastHandshakeTS = bytes.Clone(d.LastHandshakeTS)
	if d.LastSeenAt != nil {
		t := *d.LastSeenAt
		d.LastSeenAt = &t
	}
	return d
}

// UpdateDevice cập nhật tên, trạng thái kích hoạt và IP tĩnh của thiết bị trong FakeStore.
func (f *FakeStore) UpdateDevice(ctx context.Context, id, name string, enabled bool, staticIP netip.Addr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id == "" || name == "" {
		return fmt.Errorf("%w: device id and name are required", ErrInvalidInput)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	dev, ok := f.devices[id]
	if !ok {
		return ErrNotFound
	}
	if staticIP.IsValid() {
		normIP := staticIP.Unmap()
		for otherID, other := range f.devices {
			if otherID != id && other.StaticIP.IsValid() && other.StaticIP.Unmap() == normIP {
				return fmt.Errorf("%w: duplicate static ip %s", ErrConflict, normIP)
			}
		}
		dev.StaticIP = normIP
	} else {
		dev.StaticIP = netip.Addr{}
	}
	dev.Name = name
	dev.Enabled = enabled
	f.devices[id] = dev
	return nil
}

// UpdateLastHandshake lưu bản sao dấu thời gian handshake cuối cùng của thiết bị.
func (f *FakeStore) UpdateLastHandshake(ctx context.Context, deviceID string, ts []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	dev, ok := f.devices[deviceID]
	if !ok {
		return ErrNotFound
	}
	dev.LastHandshakeTS = bytes.Clone(ts)
	now := time.Now().UTC()
	dev.LastSeenAt = &now
	f.devices[deviceID] = dev
	return nil
}

// CountUsers đếm tổng số người dùng khớp từ khóa tìm kiếm trong FakeStore.
func (f *FakeStore) CountUsers(ctx context.Context, search string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	q := strings.ToLower(strings.TrimSpace(search))
	f.mu.RLock()
	defer f.mu.RUnlock()
	total := 0
	for _, u := range f.users {
		if q == "" || strings.Contains(strings.ToLower(u.FullName), q) || strings.Contains(strings.ToLower(u.Email), q) {
			total++
		}
	}
	return total, nil
}

// GetDevice trả về bản sao đầy đủ của thiết bị theo ID trong FakeStore.
func (f *FakeStore) GetDevice(ctx context.Context, id string) (DeviceRecord, error) {
	if err := ctx.Err(); err != nil {
		return DeviceRecord{}, err
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	dev, ok := f.devices[id]
	if !ok {
		return DeviceRecord{}, ErrNotFound
	}
	return cloneDeviceRecord(dev), nil
}

// GetDeviceRecord trả về bản sao đầy đủ của DeviceRecord phục vụ kiểm thử.
func (f *FakeStore) GetDeviceRecord(id string) (DeviceRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	dev, ok := f.devices[id]
	if !ok {
		return DeviceRecord{}, false
	}
	return cloneDeviceRecord(dev), true
}
