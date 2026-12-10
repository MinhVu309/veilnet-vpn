package ipam

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
)

func TestNewPool_Validation(t *testing.T) {
	cases := []struct {
		name     string
		prefix   netip.Prefix
		reserved []netip.Addr
		wantErr  bool
	}{
		{name: "invalid zero", prefix: netip.Prefix{}, wantErr: true},
		{name: "ipv6 prefix", prefix: netip.MustParsePrefix("fd00::/64"), wantErr: true},
		{name: "slash 31", prefix: netip.MustParsePrefix("10.8.0.0/31"), wantErr: true},
		{name: "slash 32", prefix: netip.MustParsePrefix("10.8.0.1/32"), wantErr: true},
		{name: "reserved outside", prefix: netip.MustParsePrefix("10.8.0.0/24"), reserved: []netip.Addr{netip.MustParseAddr("10.9.0.5")}, wantErr: true},
		{name: "valid slash 24", prefix: netip.MustParsePrefix("10.8.0.0/24"), wantErr: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewPool(tc.prefix, tc.reserved...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewPool err=%v, wantErr=%v", err, tc.wantErr)
			}
			if err == nil {
				if _, allocErr := p.Allocate("gw", netip.MustParseAddr("10.8.0.1")); !errors.Is(allocErr, ErrAddressInUse) {
					t.Fatalf("expected .1 auto-reserved with ErrAddressInUse, got %v", allocErr)
				}
			}
		})
	}
}

func TestPool_TableDrivenAllocation(t *testing.T) {
	pool, err := NewPool(netip.MustParsePrefix("10.8.0.0/29"))
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	steps := []struct {
		name     string
		deviceID string
		static   netip.Addr
		wantAddr netip.Addr
		wantErr  error
	}{
		{name: "empty id", deviceID: "", wantErr: ErrInvalidInput},
		{name: "reserved .1", deviceID: "d1", static: netip.MustParseAddr("10.8.0.1"), wantErr: ErrAddressInUse},
		{name: "network .0", deviceID: "d1", static: netip.MustParseAddr("10.8.0.0"), wantErr: ErrInvalidInput},
		{name: "broadcast .7", deviceID: "d1", static: netip.MustParseAddr("10.8.0.7"), wantErr: ErrInvalidInput},
		{name: "outside subnet", deviceID: "d1", static: netip.MustParseAddr("10.9.0.5"), wantErr: ErrInvalidInput},
		{name: "pure ipv6", deviceID: "d1", static: netip.MustParseAddr("fd00::5"), wantErr: ErrInvalidInput},
		{name: "ipv4-mapped ipv6", deviceID: "d1", static: netip.MustParseAddr("::ffff:10.8.0.5"), wantAddr: netip.MustParseAddr("10.8.0.5")},
		{name: "idempotent repeat", deviceID: "d1", static: netip.MustParseAddr("10.8.0.5"), wantAddr: netip.MustParseAddr("10.8.0.5")},
		{name: "change static conflict", deviceID: "d1", static: netip.MustParseAddr("10.8.0.6"), wantErr: ErrConflict},
		{name: "duplicate static in use", deviceID: "d2", static: netip.MustParseAddr("10.8.0.5"), wantErr: ErrAddressInUse},
		{name: "dynamic .2", deviceID: "d2", wantAddr: netip.MustParseAddr("10.8.0.2")},
		{name: "dynamic .3", deviceID: "d3", wantAddr: netip.MustParseAddr("10.8.0.3")},
		{name: "dynamic .4", deviceID: "d4", wantAddr: netip.MustParseAddr("10.8.0.4")},
		{name: "dynamic .6", deviceID: "d5", wantAddr: netip.MustParseAddr("10.8.0.6")},
		{name: "exhausted", deviceID: "d6", wantErr: ErrPoolExhausted},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			got, allocErr := pool.Allocate(st.deviceID, st.static)
			if st.wantErr != nil {
				if !errors.Is(allocErr, st.wantErr) {
					t.Fatalf("Allocate err=%v, want %v", allocErr, st.wantErr)
				}
				return
			}
			if allocErr != nil || got != st.wantAddr {
				t.Fatalf("Allocate = (%v, %v), want (%v, nil)", got, allocErr, st.wantAddr)
			}
		})
	}
}

func TestPool_StickyIPSlash16AndRace(t *testing.T) {
	pool, _ := NewPool(netip.MustParsePrefix("10.8.0.0/24"))
	_, _ = pool.Allocate("d1", netip.Addr{}) // .2
	_, _ = pool.Allocate("d2", netip.Addr{}) // .3
	_, _ = pool.Allocate("d3", netip.Addr{}) // .4
	pool.Release("d2")
	pool.Release("d3")

	// d3 kết nối lại -> nhận lại đúng IP cũ .4
	if ip, err := pool.Allocate("d3", netip.Addr{}); err != nil || ip != netip.MustParseAddr("10.8.0.4") {
		t.Fatalf("expected sticky 10.8.0.4, got %v (%v)", ip, err)
	}
	// Thiết bị mới d4 -> nhận lỗ trống nhỏ nhất .3
	if ip, err := pool.Allocate("d4", netip.Addr{}); err != nil || ip != netip.MustParseAddr("10.8.0.3") {
		t.Fatalf("expected lowest hole 10.8.0.3, got %v (%v)", ip, err)
	}

	// Kiểm tra dải /16 với .0.255 và .1.0 ở giữa dải
	p16, _ := NewPool(netip.MustParsePrefix("10.8.0.0/16"))
	for _, raw := range []string{"10.8.0.255", "10.8.1.0"} {
		addr := netip.MustParseAddr(raw)
		if got, err := p16.Allocate("dev-"+raw, addr); err != nil || got != addr {
			t.Fatalf("expected %s valid in /16, got %v (%v)", raw, got, err)
		}
	}

	// 100 goroutines đồng thời trên Pool và 50 goroutines trên FakeAllocator
	// 100 goroutines đồng thời trên Pool và 50 goroutines trên FakeAllocator
	fa := NewFakeAllocator(netip.MustParseAddr("10.8.0.1"))
	var wg sync.WaitGroup
	wg.Add(100)
	for i := 0; i < 100; i++ {
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("dev-%d", idx)
			if ip, err := pool.Allocate(id, netip.Addr{}); err == nil {
				_, _ = pool.Lookup(ip)
			}
			if idx < 50 {
				if ip, err := fa.Allocate(id, netip.Addr{}); err == nil {
					_, _ = fa.Lookup(ip)
					fa.Release(id)
				}
			}
		}(i)
	}
	wg.Wait()
}
