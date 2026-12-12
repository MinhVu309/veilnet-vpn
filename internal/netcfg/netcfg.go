package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Teardown dọn sạch các rule NAT/forward đã nạp và khôi phục net.ipv4.ip_forward ban đầu.
// Hàm an toàn khi gọi nhiều lần (idempotent).
type Teardown func() error

// Config chứa các tham số cấu hình mạng phía server.
type Config struct {
	TUNName      string       // Tên interface TUN (mặc định: "veilnet0").
	VPNSubnet    netip.Prefix // Dải mạng ảo IPv4 (mặc định: 10.8.0.0/24).
	WANInterface string       // Card mạng ra Internet; để trống sẽ tự dò theo default route.
	StateDir     string       // Thư mục lưu trạng thái ip_forward trước đó (mặc định: "/run/veilnet").
}

// DefaultConfig trả về cấu hình mặc định chuẩn của VeilNet server.
func DefaultConfig() Config {
	return Config{
		TUNName:   "veilnet0",
		VPNSubnet: netip.MustParsePrefix("10.8.0.0/24"),
		StateDir:  "/run/veilnet",
	}
}

func (c Config) normalize() (Config, error) {
	if strings.TrimSpace(c.TUNName) == "" {
		c.TUNName = "veilnet0"
	}
	if err := validateIfName(c.TUNName); err != nil {
		return Config{}, fmt.Errorf("netcfg: tunName: %w", err)
	}
	if !c.VPNSubnet.IsValid() {
		c.VPNSubnet = netip.MustParsePrefix("10.8.0.0/24")
	}
	if !c.VPNSubnet.Addr().Is4() || c.VPNSubnet.Bits() < 8 || c.VPNSubnet.Bits() > 30 || c.VPNSubnet.Masked() != c.VPNSubnet {
		return Config{}, fmt.Errorf("netcfg: vpnSubnet %q phải là địa chỉ mạng IPv4 hợp lệ (/8../30)", c.VPNSubnet)
	}
	if c.WANInterface != "" {
		if err := validateIfName(c.WANInterface); err != nil {
			return Config{}, fmt.Errorf("netcfg: wanInterface: %w", err)
		}
	}
	if strings.TrimSpace(c.StateDir) == "" {
		c.StateDir = "/run/veilnet"
	}
	return c, nil
}

func validateIfName(name string) error {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return fmt.Errorf("tên interface %q không hợp lệ", name)
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '_' && ch != '.' && ch != '-' {
			return fmt.Errorf("tên interface %q chứa ký tự không hợp lệ", name)
		}
	}
	return nil
}

func detectDefaultWAN(routeOutput string) (string, error) {
	for _, line := range strings.Split(routeOutput, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				if err := validateIfName(fields[i+1]); err != nil {
					return "", err
				}
				return fields[i+1], nil
			}
		}
	}
	return "", errors.New("không tìm thấy interface mạng mặc định (default route)")
}
