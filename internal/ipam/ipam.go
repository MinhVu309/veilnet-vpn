package ipam

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

var (
	// ErrInvalidInput is returned when a device ID, prefix, or static IP is invalid.
	ErrInvalidInput = errors.New("ipam: invalid input")
	// ErrConflict is returned when a requested static IP is reserved, in use, or conflicts with an existing lease.
	ErrConflict = errors.New("ipam: address conflict")
	// ErrPoolExhausted is returned when no free virtual IP addresses remain in the subnet.
	ErrPoolExhausted = errors.New("ipam: address pool exhausted")
)

// Allocator defines the virtual IP assignment contract used by the VPN server.
type Allocator interface {
	Allocate(deviceID string, static netip.Addr) (netip.Addr, error)
	Release(deviceID string)
	Lookup(addr netip.Addr) (deviceID string, ok bool)
}

// Pool is a thread-safe IPv4 CIDR address allocator supporting both static and dynamic leases.
type Pool struct {
	mu        sync.RWMutex
	prefix    netip.Prefix
	firstHost uint32
	lastHost  uint32
	cursor    uint32
	reserved  map[netip.Addr]struct{}
	byDevice  map[string]netip.Addr
	byAddr    map[netip.Addr]string
}

// NewPool initializes an IPv4 address pool from prefix, excluding network/broadcast addresses and any reserved IPs.
func NewPool(prefix netip.Prefix, reserved ...netip.Addr) (*Pool, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("%w: IPv4 prefix required", ErrInvalidInput)
	}
	masked := prefix.Masked()
	bits := masked.Bits()
	if bits > 30 {
		return nil, fmt.Errorf("%w: prefix /%d has no usable host range", ErrInvalidInput, bits)
	}

	base := ipv4ToUint32(masked.Addr())
	hostMask := uint32(1)<<(32-bits) - 1
	first := base + 1
	last := (base | hostMask) - 1

	resMap := make(map[netip.Addr]struct{}, len(reserved))
	for _, addr := range reserved {
		if addr.IsValid() {
			resMap[addr.Unmap()] = struct{}{}
		}
	}

	return &Pool{
		prefix:    masked,
		firstHost: first,
		lastHost:  last,
		cursor:    first,
		reserved:  resMap,
		byDevice:  make(map[string]netip.Addr),
		byAddr:    make(map[netip.Addr]string),
	}, nil
}

// Allocate assigns a static IP (if static is valid) or the next available dynamic IP to deviceID.
// Calling Allocate repeatedly for the same deviceID is idempotent when the request matches its current lease.
func (p *Pool) Allocate(deviceID string, static netip.Addr) (netip.Addr, error) {
	if deviceID == "" {
		return netip.Addr{}, fmt.Errorf("%w: deviceID is required", ErrInvalidInput)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if existing, ok := p.byDevice[deviceID]; ok {
		if !static.IsValid() || static.Unmap() == existing {
			return existing, nil
		}
		return netip.Addr{}, fmt.Errorf("%w: device %q already holds %s", ErrConflict, deviceID, existing)
	}

	if static.IsValid() {
		addr := static.Unmap()
		if !addr.Is4() || !p.prefix.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("%w: %s is outside %s", ErrInvalidInput, addr, p.prefix)
		}
		raw := ipv4ToUint32(addr)
		if raw < p.firstHost || raw > p.lastHost {
			return netip.Addr{}, fmt.Errorf("%w: %s is network or broadcast address", ErrInvalidInput, addr)
		}
		if _, isRes := p.reserved[addr]; isRes {
			return netip.Addr{}, fmt.Errorf("%w: %s is reserved", ErrConflict, addr)
		}
		if owner, inUse := p.byAddr[addr]; inUse {
			return netip.Addr{}, fmt.Errorf("%w: %s is already assigned to %q", ErrConflict, addr, owner)
		}
		p.byDevice[deviceID] = addr
		p.byAddr[addr] = deviceID
		return addr, nil
	}

	total := p.lastHost - p.firstHost + 1
	for i := uint32(0); i < total; i++ {
		offset := (p.cursor - p.firstHost + i) % total
		candidate := uint32ToIPv4(p.firstHost + offset)
		if _, isRes := p.reserved[candidate]; isRes {
			continue
		}
		if _, inUse := p.byAddr[candidate]; inUse {
			continue
		}
		p.byDevice[deviceID] = candidate
		p.byAddr[candidate] = deviceID
		nextOffset := (offset + 1) % total
		p.cursor = p.firstHost + nextOffset
		return candidate, nil
	}

	return netip.Addr{}, ErrPoolExhausted
}

// Release frees any virtual IP held by deviceID. Calling Release on an unknown deviceID is a no-op.
func (p *Pool) Release(deviceID string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	addr, ok := p.byDevice[deviceID]
	if !ok {
		return
	}
	delete(p.byDevice, deviceID)
	delete(p.byAddr, addr)
}

// Lookup returns the deviceID currently holding addr, if any.
func (p *Pool) Lookup(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	id, ok := p.byAddr[addr.Unmap()]
	return id, ok
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
