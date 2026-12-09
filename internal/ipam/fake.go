package ipam

import (
	"fmt"
	"net/netip"
	"sync"
)

// FakeAllocator is a lightweight in-memory Allocator for testing dependent packages.
type FakeAllocator struct {
	mu       sync.RWMutex
	next     uint32
	byDevice map[string]netip.Addr
	byAddr   map[netip.Addr]string
}

// NewFakeAllocator creates a FakeAllocator starting dynamic assignments from startAddr (defaults to 10.8.0.2).
func NewFakeAllocator(startAddr netip.Addr) *FakeAllocator {
	if !startAddr.IsValid() || !startAddr.Is4() {
		startAddr = netip.MustParseAddr("10.8.0.2")
	}
	return &FakeAllocator{
		next:     ipv4ToUint32(startAddr.Unmap()),
		byDevice: make(map[string]netip.Addr),
		byAddr:   make(map[netip.Addr]string),
	}
}

// Allocate assigns static (when valid) or sequential IPv4 addresses to deviceID.
func (f *FakeAllocator) Allocate(deviceID string, static netip.Addr) (netip.Addr, error) {
	if deviceID == "" {
		return netip.Addr{}, fmt.Errorf("%w: deviceID is required", ErrInvalidInput)
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if existing, ok := f.byDevice[deviceID]; ok {
		if !static.IsValid() || static.Unmap() == existing {
			return existing, nil
		}
		return netip.Addr{}, fmt.Errorf("%w: device %q already holds %s", ErrConflict, deviceID, existing)
	}

	var addr netip.Addr
	if static.IsValid() {
		addr = static.Unmap()
		if _, used := f.byAddr[addr]; used {
			return netip.Addr{}, fmt.Errorf("%w: %s already in use", ErrConflict, addr)
		}
	} else {
		for {
			candidate := uint32ToIPv4(f.next)
			f.next++
			if _, used := f.byAddr[candidate]; !used {
				addr = candidate
				break
			}
		}
	}

	f.byDevice[deviceID] = addr
	f.byAddr[addr] = deviceID
	return addr, nil
}

// Release removes any lease associated with deviceID.
func (f *FakeAllocator) Release(deviceID string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	addr, ok := f.byDevice[deviceID]
	if !ok {
		return
	}
	delete(f.byDevice, deviceID)
	delete(f.byAddr, addr)
}

// Lookup finds the deviceID owning addr.
func (f *FakeAllocator) Lookup(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "", false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	id, ok := f.byAddr[addr.Unmap()]
	return id, ok
}
