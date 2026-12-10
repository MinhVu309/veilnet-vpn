package server

import (
	"context"
	"net/netip"
)

// Các interface dưới đây khai báo ở phía dùng (server) để server chạy được
// trước khi package của Trí xong. Chữ ký khớp CONVENTIONS mục 4, nên
// ipam.Allocator và store.DeviceStore thật thỏa luôn mà không cần sửa gì.

// Allocator là phần của ipam.Allocator (TR-03) mà server cần.
type Allocator interface {
	Allocate(deviceID string, static netip.Addr) (netip.Addr, error)
	Release(deviceID string)
	Lookup(addr netip.Addr) (deviceID string, ok bool)
}

// SessionRecorder là phần ghi lịch sử phiên của store.DeviceStore (TR-04).
type SessionRecorder interface {
	RecordSessionStart(ctx context.Context, deviceID, endpoint string, ip netip.Addr) (int64, error)
	RecordSessionEnd(ctx context.Context, sessionID int64, rx, tx uint64, reason string) error
}

// Lý do kết thúc phiên ghi vào RecordSessionEnd.
const (
	ReasonKick       = "kick"
	ReasonDisabled   = "disabled"
	ReasonTimeout    = "timeout"
	ReasonDisconnect = "disconnect"
	ReasonShutdown   = "shutdown"
)
