package ipam

import "net/netip"

var _ Allocator = (*FakeAllocator)(nil)

// FakeAllocator là bộ cấp phát IP giả lập đồng bộ hành vi với Pool.
type FakeAllocator struct {
	pool *Pool
}

// NewFakeAllocator khởi tạo FakeAllocator theo dải /24 chứa startAddr (mặc định 10.8.0.0/24, chừa .1).
func NewFakeAllocator(startAddr netip.Addr) *FakeAllocator {
	prefix := netip.MustParsePrefix("10.8.0.0/24")
	if startAddr.IsValid() {
		unmapped := startAddr.Unmap()
		if unmapped.Is4() {
			prefix = netip.PrefixFrom(unmapped, 24).Masked()
		}
	}
	pool, err := NewPool(prefix)
	if err != nil {
		pool, _ = NewPool(netip.MustParsePrefix("10.8.0.0/24"))
	}
	return &FakeAllocator{pool: pool}
}

func (f *FakeAllocator) Allocate(deviceID string, static netip.Addr) (netip.Addr, error) {
	return f.pool.Allocate(deviceID, static)
}

func (f *FakeAllocator) Release(deviceID string) {
	f.pool.Release(deviceID)
}

func (f *FakeAllocator) Lookup(addr netip.Addr) (string, bool) {
	return f.pool.Lookup(addr)
}
