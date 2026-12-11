package crypto

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// InitLimiterConfig cấu hình bộ giới hạn gói INIT theo IP nguồn (VI-08, protocol.md 4.5 bước 3).
type InitLimiterConfig struct {
	// Rate là số INIT được bù lại mỗi giây cho mỗi IP nguồn.
	Rate float64
	// Burst là số INIT tối đa một IP gửi liên tiếp khi bucket đầy.
	Burst int
	// MaxEntries giới hạn số IP được theo dõi cùng lúc để bộ nhớ không phình khi bị giả IP.
	// Khi bảng đầy, IP bị bỏ là ngẫu nhiên và có thể trúng chính kẻ đang dội gói, làm nó được cấp
	// lại burst (fail-open). Vì vậy khi bị giả nhiều IP nguồn, chỉ GlobalRate thật sự giữ CPU của
	// server: nên bật GlobalRate khi cắm vào server.
	MaxEntries int
	// IdleTTL là thời gian không hoạt động để một IP bị quên (bucket coi như đã đầy lại).
	IdleTTL time.Duration
	// GlobalRate và GlobalBurst giới hạn tổng INIT mọi IP cộng lại, để chặn tốn CPU khi kẻ tấn công
	// giả nhiều IP nguồn. Bằng 0 thì không giới hạn toàn cục.
	GlobalRate  float64
	GlobalBurst int
}

// DefaultInitLimiterConfig trả giá trị mặc định: client thật thử lại mỗi 5 s (HANDSHAKE_RETRY)
// nên 1 INIT/s với burst 5 là quá rộng cho client thật và vẫn chặn kẻ gửi dồn dập.
func DefaultInitLimiterConfig() InitLimiterConfig {
	return InitLimiterConfig{
		Rate:       1,
		Burst:      5,
		MaxEntries: 65536,
		IdleTTL:    time.Minute,
	}
}

// ErrInvalidLimiterConfig báo cấu hình InitLimiter sai.
var ErrInvalidLimiterConfig = errors.New("invalid init limiter config")

type bucket struct {
	tokens float64
	last   time.Time
}

// refill bù token theo thời gian trôi qua, không vượt burst.
func (b *bucket) refill(now time.Time, rate float64, burst int) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Seconds() * rate
		if limit := float64(burst); b.tokens > limit {
			b.tokens = limit
		}
		b.last = now
	}
}

func (b *bucket) take() bool {
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// InitLimiter là token bucket theo IP nguồn cho gói INIT, an toàn khi dùng đồng thời.
// Server gọi Allow sau khi mac1 đúng và trước mọi phép DH (protocol.md 4.5).
type InitLimiter struct {
	cfg InitLimiterConfig

	mu        sync.Mutex
	buckets   map[netip.Addr]*bucket
	global    bucket
	lastPurge time.Time
}

// NewInitLimiter tạo bộ giới hạn từ cfg.
func NewInitLimiter(cfg InitLimiterConfig) (*InitLimiter, error) {
	switch {
	case cfg.Rate <= 0, cfg.Burst < 1, cfg.MaxEntries < 1, cfg.IdleTTL <= 0:
		return nil, ErrInvalidLimiterConfig
	case cfg.GlobalRate < 0, cfg.GlobalBurst < 0, (cfg.GlobalRate > 0) != (cfg.GlobalBurst > 0):
		return nil, ErrInvalidLimiterConfig
	}
	l := &InitLimiter{cfg: cfg, buckets: make(map[netip.Addr]*bucket)}
	l.global = bucket{tokens: float64(cfg.GlobalBurst)}
	return l, nil
}

// limiterKey gom IPv4-mapped về IPv4 và IPv6 về tiền tố /64 (một mạng nhà thường cấp cả /64).
func limiterKey(src netip.Addr) netip.Addr {
	src = src.Unmap()
	if src.Is6() {
		if p, err := src.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return src
}

// Allow trả true nếu INIT từ src được xử lý tiếp, false nếu phải bỏ.
// Gói bị bỏ không tốn token toàn cục.
func (l *InitLimiter) Allow(src netip.Addr, now time.Time) bool {
	key := limiterKey(src)

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		l.makeRoom(now)
		b = &bucket{tokens: float64(l.cfg.Burst), last: now}
		l.buckets[key] = b
	} else {
		b.refill(now, l.cfg.Rate, l.cfg.Burst)
	}
	if !b.take() {
		return false
	}
	if l.cfg.GlobalRate > 0 {
		l.global.refill(now, l.cfg.GlobalRate, l.cfg.GlobalBurst)
		if !l.global.take() {
			b.tokens++ // trả lại: gói bị bỏ vì giới hạn toàn cục, không phải lỗi của IP này
			return false
		}
	}
	return true
}

// makeRoom đảm bảo còn chỗ cho một IP mới: quên các IP nhàn rỗi, nếu vẫn đầy thì bỏ một IP bất kỳ
// (thứ tự duyệt map ngẫu nhiên). Bỏ một IP chỉ khiến IP đó được cấp lại burst, không chặn nhầm ai.
// Phải gọi khi đang giữ l.mu.
func (l *InitLimiter) makeRoom(now time.Time) {
	if len(l.buckets) < l.cfg.MaxEntries {
		return
	}
	if now.Sub(l.lastPurge) >= time.Second {
		l.lastPurge = now
		for k, b := range l.buckets {
			if now.Sub(b.last) >= l.cfg.IdleTTL {
				delete(l.buckets, k)
			}
		}
	}
	for k := range l.buckets {
		if len(l.buckets) < l.cfg.MaxEntries {
			return
		}
		delete(l.buckets, k)
	}
}

// Tracked trả số IP đang được theo dõi (dùng cho test và số liệu).
func (l *InitLimiter) Tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
