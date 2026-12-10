package crypto

import (
	"math"
	"time"
)

// Ngưỡng vòng đời khóa phiên, đúng docs/protocol.md mục 5.
const (
	// RekeyAfterTime là tuổi khóa mà client bắt đầu handshake mới.
	RekeyAfterTime = 120 * time.Second
	// RekeyAfterMessages là số gói đã gửi mà client bắt đầu handshake mới.
	RekeyAfterMessages uint64 = 1 << 20
	// RejectAfterTime là tuổi khóa mà cả Seal lẫn Open đều không được dùng nữa.
	RejectAfterTime = 180 * time.Second
	// RejectAfterMessages là counter tối đa (không gồm) của một khóa: 2^64 − 2^13 − 1.
	RejectAfterMessages uint64 = math.MaxUint64 - 1<<13
)

// RekeyDue cho biết client nên bắt đầu handshake mới: khóa đã đủ tuổi hoặc đã gửi đủ số gói.
// Chỉ client khởi tạo rekey (protocol.md mục 4.6); server chỉ đáp INIT.
func RekeyDue(createdAt time.Time, sent uint64, now time.Time) bool {
	return now.Sub(createdAt) >= RekeyAfterTime || sent >= RekeyAfterMessages
}

// KeyExpired cho biết khóa tạo lúc createdAt đã quá RejectAfterTime tại now: không được Seal
// hay Open bằng nó nữa, người giữ phiên phải bỏ khóa đó. Đồng hồ lùi thì khóa chưa hết hạn.
func KeyExpired(createdAt, now time.Time) bool {
	return now.Sub(createdAt) >= RejectAfterTime
}

// Expired là KeyExpired cho bộ khóa phiên.
func (k SessionKeys) Expired(now time.Time) bool { return KeyExpired(k.CreatedAt, now) }

// SentCounter cho phép đọc số gói đã Seal của một Cipher, để so với RekeyAfterMessages.
type SentCounter interface {
	Sent() uint64
}

// SentCount trả số gói đã Seal của c, hoặc false nếu c không đếm.
func SentCount(c Cipher) (uint64, bool) {
	sc, ok := c.(SentCounter)
	if !ok {
		return 0, false
	}
	return sc.Sent(), true
}
