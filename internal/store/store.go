// Package store quản lý lưu trữ SQLite, migration và trạng thái thiết bị/phiên của VeilNet VPN.
package store

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	// ErrNotFound được trả về khi không tìm thấy bản ghi hoặc khóa ngoại tham chiếu không tồn tại.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict được trả về khi vi phạm ràng buộc duy nhất (username, email, public_key, static_ip).
	ErrConflict = errors.New("store: conflict")
	// ErrInvalidInput được trả về khi tham số đầu vào rỗng hoặc sai định dạng.
	ErrInvalidInput = errors.New("store: invalid input")
)

// Device biểu diễn thông tin thiết bị VPN phục vụ xác thực handshake và định tuyến.
type Device struct {
	ID        string
	UserID    string
	Name      string
	PublicKey [32]byte
	StaticIP  netip.Addr // Giá trị zero nếu cấp phát IP động qua IPAM.
	Enabled   bool
}

// DeviceStore định nghĩa giao diện lưu trữ mà server core sử dụng trong vòng đời handshake và phiên.
type DeviceStore interface {
	// GetDeviceByPublicKey tra cứu thiết bị theo khóa công khai; trả về ErrNotFound nếu không tồn tại.
	// Nếu thiết bị hoặc người dùng sở hữu bị khóa thì Enabled luôn là false.
	GetDeviceByPublicKey(ctx context.Context, pub [32]byte) (Device, error)
	// RecordSessionStart ghi nhận phiên VPN mới bắt đầu; trả về ErrNotFound nếu deviceID không tồn tại.
	RecordSessionStart(ctx context.Context, deviceID, endpoint string, ip netip.Addr) (int64, error)
	// RecordSessionEnd cập nhật thời điểm kết thúc phiên và tổng lưu lượng; trả về ErrNotFound nếu sessionID không tồn tại.
	RecordSessionEnd(ctx context.Context, sessionID int64, rx, tx uint64, reason string) error
}

// Admin biểu diễn tài khoản quản trị viên của hệ thống.
type Admin struct {
	ID           string
	Username     string
	PasswordHash string
	CreatedAt    time.Time
}

// User biểu diễn người dùng VPN có thể sở hữu nhiều thiết bị.
type User struct {
	ID        string
	FullName  string
	Email     string
	Note      string
	Enabled   bool
	CreatedAt time.Time
}

// DeviceRecord lưu đầy đủ thông tin quản trị của một thiết bị VPN.
type DeviceRecord struct {
	ID              string
	UserID          string
	Name            string
	PublicKey       [32]byte
	StaticIP        netip.Addr
	Enabled         bool
	LastHandshakeTS []byte
	CreatedAt       time.Time
	LastSeenAt      *time.Time
}

// SessionRecord lưu lịch sử một phiên kết nối VPN của thiết bị.
type SessionRecord struct {
	ID        int64
	DeviceID  string
	Endpoint  string
	VirtualIP netip.Addr
	StartedAt time.Time
	EndedAt   *time.Time
	RxBytes   uint64
	TxBytes   uint64
	EndReason string
}

// TrafficSample lưu mẫu bộ đếm lưu lượng RX/TX định kỳ của thiết bị.
type TrafficSample struct {
	DeviceID string
	At       time.Time
	RxBytes  uint64
	TxBytes  uint64
}

// AuditEntry lưu nhật ký một thao tác thay đổi dữ liệu của quản trị viên.
type AuditEntry struct {
	ID         int64
	AdminID    string
	Action     string
	TargetType string
	TargetID   string
	At         time.Time
	DetailJSON string
}
