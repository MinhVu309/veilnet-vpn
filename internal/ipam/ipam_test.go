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
		name    string
		prefix  netip.Prefix
		wantErr bool
	}{
		{name: "invalid zero prefix", prefix: netip.Prefix{}, wantErr: true},
		{name: "ipv6 prefix rejected", prefix: netip.MustParsePrefix("fd00::/64"), wantErr: true},
		{name: "slash 31 rejected", prefix: netip.MustParsePrefix("10.8.0.0/31"), wantErr: true},
		{name: "slash 32 rejected", prefix: netip.MustParsePrefix("10.8.0.1/32"), wantErr: true},
		{name: "valid slash 24", prefix: netip.MustParsePrefix("10.8.0.0/24"), wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewPool(tc.prefix, netip.MustParseAddr("10.8.0.1"))
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewPool(%v) err=%v, wantErr=%v", tc.prefix, err, tc.wantErr)
			}
		})
	}
}

func TestPool_TableDrivenAllocation(t *testing.T) {
	prefix := netip.MustParsePrefix("10.8.0.0/29") // usable: .1 .. .6; .1 reserved -> 5 hosts
	pool, err := NewPool(prefix, netip.MustParseAddr("10.8.0.1"))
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
		{name: "empty device id", deviceID: "", wantErr: ErrInvalidInput},
		{name: "static reserved server ip", deviceID: "d1", static: netip.MustParseAddr("10.8.0.1"), wantErr: ErrConflict},
		{name: "static network addr", deviceID: "d1", static: netip.MustParseAddr("10.8.0.0"), wantErr: ErrInvalidInput},
		{name: "static broadcast addr", deviceID: "d1", static: netip.MustParseAddr("10.8.0.7"), wantErr: ErrInvalidInput},
		{name: "static outside subnet", deviceID: "d1", static: netip.MustParseAddr("10.9.0.5"), wantErr: ErrInvalidInput},
		{name: "valid static ip", deviceID: "d1", static: netip.MustParseAddr("10.8.0.5"), wantAddr: netip.MustParseAddr("10.8.0.5")},
		{name: "idempotent static repeat", deviceID: "d1", static: netip.MustParseAddr("10.8.0.5"), wantAddr: netip.MustParseAddr("10.8.0.5")},
		{name: "idempotent dynamic query on existing", deviceID: "d1", static: netip.Addr{}, wantAddr: netip.MustParseAddr("10.8.0.5")},
		{name: "conflicting new static on existing", deviceID: "d1", static: netip.MustParseAddr("10.8.0.6"), wantErr: ErrConflict},
		{name: "duplicate static ip another device", deviceID: "d2", static: netip.MustParseAddr("10.8.0.5"), wantErr: ErrConflict},
		{name: "dynamic 1", deviceID: "d2", wantAddr: netip.MustParseAddr("10.8.0.2")},
		{name: "dynamic 2", deviceID: "d3", wantAddr: netip.MustParseAddr("10.8.0.3")},
		{name: "dynamic 3", deviceID: "d4", wantAddr: netip.MustParseAddr("10.8.0.4")},
		{name: "dynamic 4 skips .5", deviceID: "d5", wantAddr: netip.MustParseAddr("10.8.0.6")},
		{name: "pool exhausted", deviceID: "d6", wantErr: ErrPoolExhausted},
	}

	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			got, err := pool.Allocate(st.deviceID, st.static)
			if st.wantErr != nil {
				if !errors.Is(err, st.wantErr) {
					t.Fatalf("Allocate(%q, %v) err=%v, want %v", st.deviceID, st.static, err, st.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != st.wantAddr {
				t.Fatalf("Allocate(%q, %v) = %v, want %v", st.deviceID, st.static, got, st.wantAddr)
			}
			owner, ok := pool.Lookup(got)
			if !ok || owner != st.deviceID {
				t.Fatalf("Lookup(%v) = (%q, %v), want (%q, true)", got, owner, ok, st.deviceID)
			}
		})
	}

	// Release d2 and verify Lookup + re-allocation
	pool.Release("d2")
	pool.Release("d2") // idempotent release
	if _, ok := pool.Lookup(netip.MustParseAddr("10.8.0.2")); ok {
		t.Fatalf("expected 10.8.0.2 to be released")
	}
	if _, ok := pool.Lookup(netip.Addr{}); ok {
		t.Fatalf("expected invalid addr lookup to be false")
	}

	reallocated, err := pool.Allocate("d6", netip.Addr{})
	if err != nil || reallocated != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("expected d6 to receive freed 10.8.0.2, got %v (err=%v)", reallocated, err)
	}
}

func TestPool_Concurrent100Goroutines(t *testing.T) {
	pool, err := NewPool(netip.MustParsePrefix("10.8.0.0/24"), netip.MustParseAddr("10.8.0.1"))
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}

	const workers = 100
	var wg sync.WaitGroup
	allocated := make(chan netip.Addr, workers)
	errs := make(chan error, workers)

	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			devID := fmt.Sprintf("dev-%d", idx)
			ip, allocErr := pool.Allocate(devID, netip.Addr{})
			if allocErr != nil {
				errs <- allocErr
				return
			}
			// Idempotent repeat under contention
			ip2, allocErr2 := pool.Allocate(devID, netip.Addr{})
			if allocErr2 != nil || ip2 != ip {
				errs <- fmt.Errorf("idempotent mismatch for %s: %v vs %v (%v)", devID, ip, ip2, allocErr2)
				return
			}
			allocated <- ip
		}(i)
	}
	wg.Wait()
	close(allocated)
	close(errs)

	for e := range errs {
		t.Fatalf("concurrent allocation error: %v", e)
	}

	seen := make(map[netip.Addr]struct{}, workers)
	for ip := range allocated {
		if _, dup := seen[ip]; dup {
			t.Fatalf("duplicate IP allocated concurrently: %v", ip)
		}
		seen[ip] = struct{}{}
	}
	if len(seen) != workers {
		t.Fatalf("expected %d unique IPs, got %d", workers, len(seen))
	}

	// Release half concurrently
	wg.Add(workers / 2)
	for i := 0; i < workers/2; i++ {
		go func(idx int) {
			defer wg.Done()
			pool.Release(fmt.Sprintf("dev-%d", idx))
		}(i)
	}
	wg.Wait()
}

func TestFakeAllocator(t *testing.T) {
	fa := NewFakeAllocator(netip.Addr{})
	ip1, err := fa.Allocate("d1", netip.Addr{})
	if err != nil || ip1 != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("unexpected ip1: %v (err=%v)", ip1, err)
	}
	ip2, err := fa.Allocate("d2", netip.MustParseAddr("10.8.0.50"))
	if err != nil || ip2 != netip.MustParseAddr("10.8.0.50") {
		t.Fatalf("unexpected ip2: %v (err=%v)", ip2, err)
	}
	if _, err := fa.Allocate("d3", netip.MustParseAddr("10.8.0.50")); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if owner, ok := fa.Lookup(ip2); !ok || owner != "d2" {
		t.Fatalf("unexpected lookup: %q %v", owner, ok)
	}
	fa.Release("d2")
	if _, ok := fa.Lookup(ip2); ok {
		t.Fatalf("expected ip2 to be released")
	}
}
