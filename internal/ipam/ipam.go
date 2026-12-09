package ipam

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

var (
	// ErrInvalidInput được trả về khi mã thiết bị, dải mạng hoặc IP tĩnh không hợp lệ.
	ErrInvalidInput = errors.New("ipam: invalid input")
	// ErrAddressInUse được trả về khi IP tĩnh đang được thiết bị khác sử dụng hoặc thuộc danh sách IP dành riêng.
	ErrAddressInUse = errors.New("ipam: address already in use")
	// ErrConflict được trả về khi thiết bị đang giữ một IP khác và yêu cầu đổi sang IP tĩnh mới mà chưa gọi Release.
	ErrConflict = errors.New("ipam: device already holds a different address")
	// ErrPoolExhausted được trả về khi dải mạng không còn địa chỉ IP khả dụng.
	ErrPoolExhausted = errors.New("ipam: address pool exhausted")
)

// Allocator định nghĩa hợp đồng cấp phát IP ảo mà server core sử dụng.
type Allocator interface {
	Allocate(deviceID string, static netip.Addr) (netip.Addr, error)
	Release(deviceID string)
	Lookup(addr netip.Addr) (deviceID string, ok bool)
}

var _ Allocator = (*Pool)(nil)

// Pool quản lý cấp phát IPv4 CIDR an toàn đồng thời, hỗ trợ cả IP tĩnh và IP động.
type Pool struct {
	mu        sync.RWMutex
	prefix    netip.Prefix
	firstHost uint32
	lastHost  uint32
	reserved  map[netip.Addr]struct{}
	byDevice  map[string]netip.Addr
	byAddr    map[netip.Addr]string
	lastIP    map[string]netip.Addr
}

// NewPool khởi tạo bộ cấp phát IPv4 từ dải prefix, tự động chừa địa chỉ mạng, broadcast và host đầu tiên (.1).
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

	resMap := make(map[netip.Addr]struct{}, len(reserved)+1)
	resMap[uint32ToIPv4(first)] = struct{}{}
	for _, addr := range reserved {
		if !addr.IsValid() {
			continue
		}
		unmapped := addr.Unmap()
		if !unmapped.Is4() || !masked.Contains(unmapped) {
			return nil, fmt.Errorf("%w: reserved address %s is outside %s", ErrInvalidInput, addr, masked)
		}
		resMap[unmapped] = struct{}{}
	}
	return &Pool{
		prefix: masked, firstHost: first, lastHost: last,
		reserved: resMap, byDevice: make(map[string]netip.Addr),
		byAddr: make(map[netip.Addr]string), lastIP: make(map[string]netip.Addr),
	}, nil
}

// Allocate cấp phát IP tĩnh hoặc động; caller phải gọi Release trước khi đổi sang staticIp mới.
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
		return netip.Addr{}, fmt.Errorf("%w: device %q already holds %s (release first)", ErrConflict, deviceID, existing)
	}
	if static.IsValid() {
		addr := static.Unmap()
		if !addr.Is4() || !p.prefix.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("%w: %s is outside %s", ErrInvalidInput, static, p.prefix)
		}
		raw := ipv4ToUint32(addr)
		if raw < p.firstHost || raw > p.lastHost {
			return netip.Addr{}, fmt.Errorf("%w: %s is network or broadcast address", ErrInvalidInput, addr)
		}
		if _, isRes := p.reserved[addr]; isRes {
			return netip.Addr{}, fmt.Errorf("%w: %s is reserved", ErrAddressInUse, addr)
		}
		if owner, inUse := p.byAddr[addr]; inUse {
			return netip.Addr{}, fmt.Errorf("%w: %s is held by %q", ErrAddressInUse, addr, owner)
		}
		p.assignLocked(deviceID, addr)
		return addr, nil
	}
	if prev, hasPrev := p.lastIP[deviceID]; hasPrev {
		if _, isRes := p.reserved[prev]; !isRes {
			if _, inUse := p.byAddr[prev]; !inUse {
				p.assignLocked(deviceID, prev)
				return prev, nil
			}
		}
	}
	for raw := p.firstHost; raw <= p.lastHost; raw++ {
		candidate := uint32ToIPv4(raw)
		if _, isRes := p.reserved[candidate]; isRes {
			continue
		}
		if _, inUse := p.byAddr[candidate]; inUse {
			continue
		}
		p.assignLocked(deviceID, candidate)
		return candidate, nil
	}
	return netip.Addr{}, ErrPoolExhausted
}

func (p *Pool) assignLocked(deviceID string, addr netip.Addr) {
	p.byDevice[deviceID] = addr
	p.byAddr[addr] = deviceID
	p.lastIP[deviceID] = addr
}

// Release giải phóng IP đang cấp cho deviceID nhưng giữ lại lastIP để cấp lại khi kết nối lại.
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

// Lookup trả về deviceID đang giữ địa chỉ addr nếu có.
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
