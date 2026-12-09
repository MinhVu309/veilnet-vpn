package protocol

import (
	"fmt"
	"net/netip"
)

// TunnelConfigLen là kích thước TunnelConfig trước khi mã hóa.
const TunnelConfigLen = 16

// FlagFullTunnel (bit 0 của flags): client đưa toàn bộ lưu lượng qua tunnel.
const FlagFullTunnel uint8 = 1 << 0

// TunnelConfig là cấu hình server gửi cho client trong enc_config của RESP.
//
//	virtual_ip 4 · prefix_len 1 · flags 1 · mtu 2 · dns 4 · keepalive_s 2 · reserved 2
type TunnelConfig struct {
	VirtualIP        netip.Addr // IPv4 ảo cấp cho client
	PrefixLen        uint8      // độ dài prefix mạng ảo, 0..32
	FullTunnel       bool
	MTU              uint16
	DNS              netip.Addr // IPv4; zero = không đặt DNS
	KeepaliveSeconds uint16
}

// Validate kiểm các trường trước khi gửi.
func (c TunnelConfig) Validate() error {
	if !c.VirtualIP.Is4() {
		return fmt.Errorf("%w: virtual_ip phải là IPv4", ErrConfig)
	}
	if c.PrefixLen > 32 {
		return fmt.Errorf("%w: prefix_len %d > 32", ErrConfig, c.PrefixLen)
	}
	if c.MTU < 576 {
		return fmt.Errorf("%w: mtu %d < 576", ErrConfig, c.MTU)
	}
	if c.DNS.IsValid() && !c.DNS.Is4() {
		return fmt.Errorf("%w: dns phải là IPv4", ErrConfig)
	}
	return nil
}

// MarshalBinary trả 16 byte của cấu hình.
func (c TunnelConfig) MarshalBinary() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, TunnelConfigLen)
	ip := c.VirtualIP.As4()
	b = append(b, ip[:]...)
	b = append(b, c.PrefixLen)
	var flags uint8
	if c.FullTunnel {
		flags |= FlagFullTunnel
	}
	b = append(b, flags)
	b = le.AppendUint16(b, c.MTU)
	var dns [4]byte
	if c.DNS.IsValid() {
		dns = c.DNS.As4()
	}
	b = append(b, dns[:]...)
	b = le.AppendUint16(b, c.KeepaliveSeconds)
	return append(b, 0, 0), nil
}

// UnmarshalBinary đọc 16 byte cấu hình. Bit flags chưa định nghĩa và
// reserved phải bằng 0.
func (c *TunnelConfig) UnmarshalBinary(b []byte) error {
	if len(b) != TunnelConfigLen {
		return fmt.Errorf("%w: TunnelConfig cần %d byte, nhận %d", ErrLength, TunnelConfigLen, len(b))
	}
	if b[14] != 0 || b[15] != 0 {
		return ErrReserved
	}
	flags := b[5]
	if flags&^FlagFullTunnel != 0 {
		return fmt.Errorf("%w: flags 0x%02x có bit lạ", ErrConfig, flags)
	}
	var out TunnelConfig
	out.VirtualIP = netip.AddrFrom4([4]byte(b[0:4]))
	out.PrefixLen = b[4]
	out.FullTunnel = flags&FlagFullTunnel != 0
	out.MTU = le.Uint16(b[6:8])
	if dns := [4]byte(b[8:12]); dns != [4]byte{} {
		out.DNS = netip.AddrFrom4(dns)
	}
	out.KeepaliveSeconds = le.Uint16(b[12:14])
	if err := out.Validate(); err != nil {
		return err
	}
	*c = out
	return nil
}
