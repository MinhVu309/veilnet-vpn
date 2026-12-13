package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

const defaultTimestampOpTimeout = 3 * time.Second

// TimestampStore định nghĩa phần truy vấn và cập nhật last_handshake_ts mà TimestampGuard cần.
type TimestampStore interface {
	GetDevice(ctx context.Context, id string) (DeviceRecord, error)
	UpdateLastHandshake(ctx context.Context, deviceID string, ts []byte) error
}

// TimestampGuard giữ và kiểm chống phát lại timestamp HANDSHAKE_INIT theo thiết bị,
// đồng thời lưu bền vững last_handshake_ts xuống store để sống sót qua các lần khởi động lại server.
type TimestampGuard struct {
	store   TimestampStore
	timeout time.Duration

	mu   sync.Mutex
	last map[string][protocol.TimestampLen]byte
}

var _ crypto.TimestampGuard = (*TimestampGuard)(nil)

// NewTimestampGuard tạo bộ kiểm chống phát lại handshake gắn với store.
func NewTimestampGuard(st TimestampStore) *TimestampGuard {
	return &TimestampGuard{
		store:   st,
		timeout: defaultTimestampOpTimeout,
		last:    make(map[string][protocol.TimestampLen]byte),
	}
}

// Advance kiểm tra timestamp TAI64N của gói HANDSHAKE_INIT và lưu mốc mới nhất vào store.
func (g *TimestampGuard) Advance(deviceID string, ts [protocol.TimestampLen]byte, now time.Time) error {
	upper := encodeTAI64N(now.Add(crypto.HandshakeTimestampSkew))
	if bytes.Compare(ts[:], upper[:]) > 0 {
		return crypto.ErrBadTimestamp
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	prev, hasPrev := g.last[deviceID]
	if !hasPrev && g.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
		dev, err := g.store.GetDevice(ctx, deviceID)
		cancel()
		if err != nil {
			return fmt.Errorf("nạp last_handshake_ts của %s: %w", deviceID, err)
		}
		if len(dev.LastHandshakeTS) == protocol.TimestampLen {
			copy(prev[:], dev.LastHandshakeTS)
			hasPrev = true
			g.last[deviceID] = prev
		}
	}

	if hasPrev {
		if bytes.Compare(ts[:], prev[:]) <= 0 {
			return crypto.ErrReplayedHandshake
		}
	} else {
		lower := encodeTAI64N(now.Add(-crypto.HandshakeTimestampSkew))
		if bytes.Compare(ts[:], lower[:]) < 0 {
			return crypto.ErrBadTimestamp
		}
	}

	if g.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
		err := g.store.UpdateLastHandshake(ctx, deviceID, ts[:])
		cancel()
		if err != nil {
			return fmt.Errorf("lưu last_handshake_ts của %s: %w", deviceID, err)
		}
	}

	g.last[deviceID] = ts
	return nil
}

// encodeTAI64N mã hóa thời điểm theo chuẩn TAI64N 12 byte (2^62 + giây big-endian, nano giây big-endian).
func encodeTAI64N(t time.Time) [protocol.TimestampLen]byte {
	var b [protocol.TimestampLen]byte
	sec := t.Unix()
	if sec < 0 {
		sec = 0
	}
	binary.BigEndian.PutUint64(b[0:8], 1<<62+uint64(sec)) // #nosec G115 -- sec đã chặn âm.
	nsec := t.Nanosecond()
	if nsec < 0 {
		nsec = 0
	}
	binary.BigEndian.PutUint32(b[8:12], uint32(nsec)) // #nosec G115 -- Nanosecond luôn trong [0, 999999999].
	return b
}
