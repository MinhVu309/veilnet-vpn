package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

// addrFromIndex tạo IPv4 10.x.y.z khác nhau theo i, không ép kiểu thu hẹp.
func addrFromIndex(i uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 10<<24|i&0xffffff)
	return netip.AddrFrom4(b)
}

func newLimiter(t *testing.T, mutate func(*InitLimiterConfig)) *InitLimiter {
	t.Helper()
	cfg := DefaultInitLimiterConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	l, err := NewInitLimiter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestInitLimiterBurstThenDeny(t *testing.T) {
	l := newLimiter(t, nil)
	ip := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 5; i++ {
		if !l.Allow(ip, t0) {
			t.Fatalf("INIT thứ %d trong burst bị chặn", i+1)
		}
	}
	if l.Allow(ip, t0) {
		t.Fatal("INIT vượt burst phải bị chặn")
	}
}

func TestInitLimiterRefill(t *testing.T) {
	l := newLimiter(t, nil)
	ip := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 5; i++ {
		l.Allow(ip, t0)
	}
	if l.Allow(ip, t0.Add(500*time.Millisecond)) {
		t.Fatal("0,5 s mới bù 0,5 token, chưa đủ 1")
	}
	if !l.Allow(ip, t0.Add(1100*time.Millisecond)) {
		t.Fatal("sau 1,1 s phải có 1 token")
	}
	if l.Allow(ip, t0.Add(1100*time.Millisecond)) {
		t.Fatal("token đã dùng hết")
	}
	// Nghỉ lâu thì bucket đầy lại nhưng không vượt burst.
	later := t0.Add(time.Hour)
	allowed := 0
	for i := 0; i < 20; i++ {
		if l.Allow(ip, later) {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("sau khi nghỉ chỉ được burst=5, được %d", allowed)
	}
}

func TestInitLimiterIndependentIPs(t *testing.T) {
	l := newLimiter(t, nil)
	attacker := netip.MustParseAddr("198.51.100.1")
	client := netip.MustParseAddr("203.0.113.9")
	for i := 0; i < 100; i++ {
		l.Allow(attacker, t0)
	}
	if !l.Allow(client, t0) {
		t.Fatal("IP khác bị ảnh hưởng bởi kẻ tấn công")
	}
}

func TestInitLimiterKeys(t *testing.T) {
	l := newLimiter(t, nil)
	// IPv4-mapped dùng chung bucket với IPv4.
	a := netip.MustParseAddr("203.0.113.7")
	b := netip.MustParseAddr("::ffff:203.0.113.7")
	for i := 0; i < 5; i++ {
		l.Allow(a, t0)
	}
	if l.Allow(b, t0) {
		t.Fatal("IPv4-mapped phải cùng bucket với IPv4")
	}
	// IPv6 cùng /64 dùng chung, khác /64 thì riêng.
	v1 := netip.MustParseAddr("2001:db8:1:1::1")
	v2 := netip.MustParseAddr("2001:db8:1:1:ffff::2")
	v3 := netip.MustParseAddr("2001:db8:1:2::1")
	for i := 0; i < 5; i++ {
		l.Allow(v1, t0)
	}
	if l.Allow(v2, t0) {
		t.Fatal("cùng /64 phải chung bucket")
	}
	if !l.Allow(v3, t0) {
		t.Fatal("khác /64 phải có bucket riêng")
	}
}

func TestInitLimiterFloodRealClientServed(t *testing.T) {
	// Kẻ tấn công gửi 10.000 INIT/giây từ một IP trong 3 giây; client thật thử lại mỗi 5 s.
	l := newLimiter(t, nil)
	attacker := netip.MustParseAddr("198.51.100.1")
	client := netip.MustParseAddr("203.0.113.9")

	attackerAllowed, clientAllowed := 0, 0
	for ms := 0; ms < 3000; ms++ {
		now := t0.Add(time.Duration(ms) * time.Millisecond)
		for i := 0; i < 10; i++ { // 10 gói/ms = 10.000 gói/s
			if l.Allow(attacker, now) {
				attackerAllowed++
			}
		}
		if ms%1000 == 500 && l.Allow(client, now) {
			clientAllowed++
		}
	}
	// 30.000 gói gửi, chỉ burst 5 + 1 INIT/s × 3 s lọt qua.
	if attackerAllowed > 5+3+1 {
		t.Fatalf("kẻ tấn công lọt %d/30000 INIT, quá nhiều", attackerAllowed)
	}
	if clientAllowed != 3 {
		t.Fatalf("client thật được %d/3 INIT", clientAllowed)
	}
}

func TestInitLimiterGlobalLimit(t *testing.T) {
	l := newLimiter(t, func(c *InitLimiterConfig) {
		c.GlobalRate = 10
		c.GlobalBurst = 20
	})
	// Giả 1000 IP khác nhau cùng gửi một lúc: tổng chỉ được GlobalBurst.
	allowed := 0
	for i := uint32(0); i < 1000; i++ {
		if l.Allow(addrFromIndex(i), t0) {
			allowed++
		}
	}
	if allowed != 20 {
		t.Fatalf("giới hạn toàn cục: %d INIT lọt, mong đợi 20", allowed)
	}
	// Gói bị chặn vì giới hạn toàn cục không tốn token của IP đó.
	ip := addrFromIndex(999) // IP cuối, bị chặn bởi global
	if !l.Allow(ip, t0.Add(time.Second)) {
		t.Fatal("sau 1 s global có 10 token mới, IP chưa tốn token phải qua")
	}
}

func TestInitLimiterBoundedMemory(t *testing.T) {
	l := newLimiter(t, func(c *InitLimiterConfig) { c.MaxEntries = 100 })
	for i := uint32(0); i < 10000; i++ {
		l.Allow(addrFromIndex(i), t0)
		if n := l.Tracked(); n > 100 {
			t.Fatalf("theo dõi %d IP, vượt MaxEntries=100", n)
		}
	}
}

func TestInitLimiterPurgesIdle(t *testing.T) {
	l := newLimiter(t, func(c *InitLimiterConfig) { c.MaxEntries = 10 })
	for i := uint32(0); i < 10; i++ {
		l.Allow(addrFromIndex(i), t0)
	}
	later := t0.Add(2 * time.Minute)
	l.Allow(netip.MustParseAddr("192.0.2.1"), later)
	if n := l.Tracked(); n != 1 {
		t.Fatalf("các IP nhàn rỗi phải bị quên, còn %d", n)
	}
}

func TestInitLimiterConfigValidation(t *testing.T) {
	bad := []func(*InitLimiterConfig){
		func(c *InitLimiterConfig) { c.Rate = 0 },
		func(c *InitLimiterConfig) { c.Burst = 0 },
		func(c *InitLimiterConfig) { c.MaxEntries = 0 },
		func(c *InitLimiterConfig) { c.IdleTTL = 0 },
		func(c *InitLimiterConfig) { c.GlobalRate = 5 },  // thiếu GlobalBurst
		func(c *InitLimiterConfig) { c.GlobalBurst = 5 }, // thiếu GlobalRate
		func(c *InitLimiterConfig) { c.GlobalRate = -1 },
	}
	for i, mutate := range bad {
		cfg := DefaultInitLimiterConfig()
		mutate(&cfg)
		if _, err := NewInitLimiter(cfg); !errors.Is(err, ErrInvalidLimiterConfig) {
			t.Fatalf("cấu hình sai #%d: %v", i, err)
		}
	}
}

func TestInitLimiterConcurrent(t *testing.T) {
	l := newLimiter(t, nil)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := netip.MustParseAddr("203.0.113.7")
			for i := 0; i < 100; i++ {
				if l.Allow(ip, t0) {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("đồng thời: %d INIT lọt, mong đợi đúng burst=5", allowed.Load())
	}
}

func BenchmarkInitLimiterAllow(b *testing.B) {
	l, _ := NewInitLimiter(DefaultInitLimiterConfig())
	ips := make([]netip.Addr, 1024)
	for i := range ips {
		ips[i] = netip.MustParseAddr(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff))
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		l.Allow(ips[i&1023], t0.Add(time.Duration(i)*time.Microsecond))
	}
}
