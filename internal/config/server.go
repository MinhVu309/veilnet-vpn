package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
	// DefaultNATStateDir là nơi netcfg lưu giá trị ip_forward cũ để khôi phục khi dừng.
	DefaultNATStateDir = "/run/veilnet"

	// Giới hạn INIT mặc định (VI-08). Client thật thử lại mỗi 5 s nên 1 INIT/s,
	// burst 5 cho mỗi IP là rộng; giới hạn tổng chặn kẻ giả nhiều IP nguồn.
	DefaultInitRate        = 1.0
	DefaultInitBurst       = 5
	DefaultInitGlobalRate  = 500.0
	DefaultInitGlobalBurst = 1000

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
	InitLimit      InitLimit
	NAT            NAT
	Admin          Admin
}

// NAT là cấu hình để server tự bật ip_forward, NAT và MSS clamp (VU-08) qua
// internal/netcfg. Mặc định tắt để không đụng firewall máy dev.
type NAT struct {
	Enabled bool
	// WANInterface là card mạng ra Internet; trống thì netcfg tự dò default route.
	WANInterface string
	// StateDir lưu trạng thái ip_forward cũ để khôi phục khi dừng.
	StateDir string
}

// InitLimit giới hạn gói HANDSHAKE_INIT (docs/protocol.md 4.5 bước 3).
type InitLimit struct {
	Rate  float64 // INIT/giây mỗi IP nguồn
	Burst int     // INIT liên tiếp tối đa mỗi IP
	// GlobalRate/GlobalBurst giới hạn tổng mọi IP; cả hai bằng 0 thì tắt.
	GlobalRate  float64
	GlobalBurst int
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
	// Endpoint là địa chỉ public `host:port` ghi vào veilnet.yaml mà admin
	// API sinh cho thiết bị mới; trống thì admin dùng giá trị mặc định của nó.
	Endpoint string
	// WebDir là thư mục web admin đã build (web/admin/dist, gói release để ở
	// web-admin/); trống thì dùng trang tạm nhúng trong binary.
	WebDir string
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
	InitLimit        struct {
		Rate        *float64 `yaml:"rate"`
		Burst       *int     `yaml:"burst"`
		GlobalRate  *float64 `yaml:"globalRate"`
		GlobalBurst *int     `yaml:"globalBurst"`
	} `yaml:"initLimit"`
	NAT struct {
		Enabled      bool   `yaml:"enabled"`
		WANInterface string `yaml:"wanInterface"`
		StateDir     string `yaml:"stateDir"`
	} `yaml:"nat"`
	Admin struct {
		Listen   []string `yaml:"listen"`
		Endpoint string   `yaml:"endpoint"`
		WebDir   string   `yaml:"webDir"`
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
	if err := checkIfName("tun.name", cfg.TUN.Name); err != nil {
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

	errs = append(errs, cfg.buildInitLimit(raw)...)
	errs = append(errs, cfg.buildNAT(raw)...)

	if cfg.Network.IsValid() {
		errs = append(errs, cfg.buildAdmin(raw.Admin.Listen)...)
		errs = append(errs, cfg.buildAdminEndpoint(raw.Admin.Endpoint)...)
		cfg.Admin.WebDir = strings.TrimSpace(raw.Admin.WebDir)
	}
	if jwtSecret != "" && len(jwtSecret) < minJWTSecretLen {
		errs = append(errs, invalid("%s cần ít nhất %d ký tự", EnvJWTSecret, minJWTSecretLen))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (s *Server) buildInitLimit(raw *fileServer) []error {
	l := &raw.InitLimit
	s.InitLimit = InitLimit{
		Rate:        deref(l.Rate, DefaultInitRate),
		Burst:       deref(l.Burst, DefaultInitBurst),
		GlobalRate:  deref(l.GlobalRate, DefaultInitGlobalRate),
		GlobalBurst: deref(l.GlobalBurst, DefaultInitGlobalBurst),
	}
	il := s.InitLimit
	var errs []error
	if !(il.Rate > 0) || il.Burst < 1 {
		errs = append(errs, invalid("initLimit: rate phải > 0 và burst ≥ 1"))
	}
	if il.GlobalRate < 0 || il.GlobalBurst < 0 || (il.GlobalRate > 0) != (il.GlobalBurst > 0) {
		errs = append(errs, invalid("initLimit: globalRate và globalBurst phải cùng > 0 (hoặc cùng = 0 để tắt)"))
	}
	return errs
}

// buildNAT kiểm tra mục nat. Giá trị chỉ được kiểm khi có điền, kể cả lúc
// enabled=false, để lỗi gõ sai lộ ra sớm thay vì đến lúc bật mới nổ.
func (s *Server) buildNAT(raw *fileServer) []error {
	n := &raw.NAT
	s.NAT = NAT{
		Enabled:      n.Enabled,
		WANInterface: strings.TrimSpace(n.WANInterface),
		StateDir:     orDefault(n.StateDir, DefaultNATStateDir),
	}
	var errs []error
	if s.NAT.WANInterface != "" {
		if err := checkIfName("nat.wanInterface", s.NAT.WANInterface); err != nil {
			errs = append(errs, err)
		}
	}
	if !filepath.IsAbs(s.NAT.StateDir) {
		errs = append(errs, invalid("nat.stateDir %q phải là đường dẫn tuyệt đối", s.NAT.StateDir))
	}
	return errs
}

func deref[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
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

// buildAdminEndpoint kiểm admin.endpoint: `host:port`, host là IP hoặc tên miền.
func (s *Server) buildAdminEndpoint(endpoint string) []error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return []error{invalid("admin.endpoint %q: cần dạng host:port", endpoint)}
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return []error{invalid("admin.endpoint %q: cổng phải trong 1..65535", endpoint)}
	}
	s.Admin.Endpoint = endpoint
	return nil
}

// checkIfName kiểm tên interface; field là tên trường YAML để báo lỗi.
func checkIfName(field, name string) error {
	if len(name) > maxIfNameLen || name == "." || name == ".." ||
		strings.ContainsAny(name, "/: \t\r\n\x00%") {
		return invalid("%s %q không hợp lệ (tối đa %d ký tự, không có / : khoảng trắng)", field, name, maxIfNameLen)
	}
	return nil
}

func orDefault(v, def string) string {
	if v = strings.TrimSpace(v); v == "" {
		return def
	}
	return v
}
