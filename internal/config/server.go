package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Giá trị mặc định khi server.yaml bỏ trống trường tương ứng.
const (
	DefaultListen    = "0.0.0.0:51900"
	DefaultTUNName   = "veilnet0"
	DefaultMTU       = 1400
	DefaultNetwork   = "10.8.0.0/24"
	DefaultKeepalive = 15
	// DefaultSessionTimeout là SESSION_TIMEOUT (giây, docs/protocol.md mục 5).
	DefaultSessionTimeout = 60
	DefaultAdminPort      = 8080

	minMTU          = 576
	maxMTU          = 9000
	maxIfNameLen    = 15 // IFNAMSIZ - 1 trên Linux
	minJWTSecretLen = 32
)

// Biến môi trường ghi đè server.yaml.
const (
	EnvListen         = "VEILNET_LISTEN"
	EnvPrivateKeyFile = "VEILNET_PRIVATE_KEY_FILE"
	EnvDB             = "VEILNET_DB"
	EnvDNS            = "VEILNET_DNS"
	EnvJWTSecret      = "VEILNET_JWT_SECRET" // #nosec G101 -- tên biến môi trường, không phải bí mật.
)

// ErrInvalid bọc mọi lỗi kiểm tra cấu hình.
var ErrInvalid = errors.New("config: cấu hình không hợp lệ")

// Server là cấu hình đã kiểm tra của veilnet-server.
type Server struct {
	Listen           netip.AddrPort
	PrivateKeyFile   string
	TUN              TUN
	Network          netip.Prefix // dải mạng ảo, server là địa chỉ đầu tiên (.1)
	DNS              netip.Addr   // zero = không đẩy DNS cho client
	DB               string
	KeepaliveSeconds uint16
	// SessionTimeout: phiên im lặng quá lâu thì server hủy (VU-10).
	SessionTimeout time.Duration
	Admin          Admin
}

// TUN là cấu hình interface TUN phía server.
type TUN struct {
	Name string
	MTU  int
}

// Admin là cấu hình admin API (D09: chỉ nghe IP server trong VPN và loopback).
type Admin struct {
	Listen    []netip.AddrPort
	JWTSecret string `json:"-"` // từ VEILNET_JWT_SECRET
}

// ServerIP trả IP ảo của server: địa chỉ đầu tiên sau địa chỉ mạng.
func (s *Server) ServerIP() netip.Addr {
	return s.Network.Addr().Next()
}

// ServerPrefix trả IP server kèm độ dài prefix, dùng để gán cho TUN.
func (s *Server) ServerPrefix() netip.Prefix {
	return netip.PrefixFrom(s.ServerIP(), s.Network.Bits())
}

type fileServer struct {
	Listen         string `yaml:"listen"`
	PrivateKeyFile string `yaml:"privateKeyFile"`
	TUN            struct {
		Name string `yaml:"name"`
		MTU  int    `yaml:"mtu"`
	} `yaml:"tun"`
	Network          string `yaml:"network"`
	DNS              string `yaml:"dns"`
	DB               string `yaml:"db"`
	KeepaliveSeconds *int   `yaml:"keepaliveSeconds"`
	SessionTimeout   *int   `yaml:"sessionTimeoutSeconds"`
	Admin            struct {
		Listen []string `yaml:"listen"`
	} `yaml:"admin"`
}

// LoadServer đọc file YAML ở path rồi áp biến môi trường và kiểm tra.
func LoadServer(path string) (*Server, error) {
	f, err := os.Open(path) // #nosec G304 -- đường dẫn do người vận hành truyền vào.
	if err != nil {
		return nil, fmt.Errorf("config: mở %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	cfg, err := ParseServer(f, os.LookupEnv)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// ParseServer đọc YAML từ r. lookupEnv thường là os.LookupEnv; truyền nil để
// bỏ qua biến môi trường (dùng trong test).
func ParseServer(r io.Reader, lookupEnv func(string) (string, bool)) (*Server, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("config: đọc YAML: %w", err)
	}
	var raw fileServer
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: YAML: %v", ErrInvalid, err)
	}
	if lookupEnv == nil {
		lookupEnv = func(string) (string, bool) { return "", false }
	}
	override := func(dst *string, key string) {
		if v, ok := lookupEnv(key); ok && v != "" {
			*dst = v
		}
	}
	override(&raw.Listen, EnvListen)
	override(&raw.PrivateKeyFile, EnvPrivateKeyFile)
	override(&raw.DB, EnvDB)
	override(&raw.DNS, EnvDNS)
	secret, _ := lookupEnv(EnvJWTSecret)
	return raw.build(secret)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func (raw *fileServer) build(jwtSecret string) (*Server, error) {
	var errs []error
	cfg := &Server{
		PrivateKeyFile: strings.TrimSpace(raw.PrivateKeyFile),
		DB:             strings.TrimSpace(raw.DB),
		TUN:            TUN{Name: raw.TUN.Name, MTU: raw.TUN.MTU},
		Admin:          Admin{JWTSecret: jwtSecret},
	}

	listen := orDefault(raw.Listen, DefaultListen)
	ap, err := netip.ParseAddrPort(listen)
	switch {
	case err != nil:
		errs = append(errs, invalid("listen %q: %v", listen, err))
	case ap.Port() == 0:
		errs = append(errs, invalid("listen %q: cổng phải khác 0", listen))
	default:
		cfg.Listen = ap
	}

	if cfg.PrivateKeyFile == "" {
		errs = append(errs, invalid("privateKeyFile trống"))
	}
	if cfg.DB == "" {
		errs = append(errs, invalid("db trống"))
	}

	if cfg.TUN.Name == "" {
		cfg.TUN.Name = DefaultTUNName
	}
	if err := checkIfName(cfg.TUN.Name); err != nil {
		errs = append(errs, err)
	}
	if cfg.TUN.MTU == 0 {
		cfg.TUN.MTU = DefaultMTU
	}
	if cfg.TUN.MTU < minMTU || cfg.TUN.MTU > maxMTU {
		errs = append(errs, invalid("tun.mtu %d ngoài %d..%d", cfg.TUN.MTU, minMTU, maxMTU))
	}

	network := orDefault(raw.Network, DefaultNetwork)
	pfx, err := netip.ParsePrefix(network)
	switch {
	case err != nil:
		errs = append(errs, invalid("network %q: %v", network, err))
	case !pfx.Addr().Is4():
		errs = append(errs, invalid("network %q phải là IPv4", network))
	case pfx.Bits() < 8 || pfx.Bits() > 30:
		errs = append(errs, invalid("network %q: prefix phải trong /8../30", network))
	case pfx.Masked() != pfx:
		errs = append(errs, invalid("network %q phải là địa chỉ mạng (%s)", network, pfx.Masked()))
	default:
		cfg.Network = pfx
	}

	if dns := strings.TrimSpace(raw.DNS); dns != "" {
		a, err := netip.ParseAddr(dns)
		if err != nil || !a.Is4() {
			errs = append(errs, invalid("dns %q phải là IPv4", dns))
		} else {
			cfg.DNS = a
		}
	}

	keepalive := DefaultKeepalive
	if raw.KeepaliveSeconds != nil {
		keepalive = *raw.KeepaliveSeconds
	}
	if keepalive < 1 || keepalive > 3600 {
		errs = append(errs, invalid("keepaliveSeconds %d ngoài 1..3600", keepalive))
	} else {
		cfg.KeepaliveSeconds = uint16(keepalive) // #nosec G115 -- đã kiểm 1..3600.
	}

	timeout := DefaultSessionTimeout
	if raw.SessionTimeout != nil {
		timeout = *raw.SessionTimeout
	}
	// Phiên phải sống qua ít nhất 2 chu kỳ keepalive, nếu không sẽ bị hủy oan.
	if timeout < 2*keepalive || timeout > 3600 {
		errs = append(errs, invalid("sessionTimeoutSeconds %d phải trong %d..3600 (≥ 2 × keepaliveSeconds)", timeout, 2*keepalive))
	} else {
		cfg.SessionTimeout = time.Duration(timeout) * time.Second
	}

	if cfg.Network.IsValid() {
		errs = append(errs, cfg.buildAdmin(raw.Admin.Listen)...)
	}
	if jwtSecret != "" && len(jwtSecret) < minJWTSecretLen {
		errs = append(errs, invalid("%s cần ít nhất %d ký tự", EnvJWTSecret, minJWTSecretLen))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (s *Server) buildAdmin(listen []string) []error {
	if len(listen) == 0 {
		listen = []string{
			netip.AddrPortFrom(s.ServerIP(), DefaultAdminPort).String(),
			"127.0.0.1:" + strconv.Itoa(DefaultAdminPort),
		}
	}
	var errs []error
	for _, l := range listen {
		ap, err := netip.ParseAddrPort(l)
		if err != nil {
			errs = append(errs, invalid("admin.listen %q: %v", l, err))
			continue
		}
		// D09: admin chỉ nghe ở IP server trong VPN hoặc loopback.
		if ap.Addr() != s.ServerIP() && !ap.Addr().IsLoopback() {
			errs = append(errs, invalid("admin.listen %q: chỉ được nghe %s hoặc loopback (D09)", l, s.ServerIP()))
			continue
		}
		s.Admin.Listen = append(s.Admin.Listen, ap)
	}
	return errs
}

func checkIfName(name string) error {
	if len(name) > maxIfNameLen || name == "." || name == ".." ||
		strings.ContainsAny(name, "/: \t\r\n\x00%") {
		return invalid("tun.name %q không hợp lệ (tối đa %d ký tự, không có / : khoảng trắng)", name, maxIfNameLen)
	}
	return nil
}

func orDefault(v, def string) string {
	if v = strings.TrimSpace(v); v == "" {
		return def
	}
	return v
}
