package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadServerExample(t *testing.T) {
	cfg, err := LoadServer(filepath.Join("..", "..", "server.example.yaml"))
	if err != nil {
		t.Fatalf("server.example.yaml phải hợp lệ: %v", err)
	}
	if cfg.Listen != netip.MustParseAddrPort("0.0.0.0:51900") {
		t.Errorf("Listen = %s", cfg.Listen)
	}
	if cfg.TUN != (TUN{Name: "veilnet0", MTU: 1400}) {
		t.Errorf("TUN = %+v", cfg.TUN)
	}
	if cfg.ServerPrefix() != netip.MustParsePrefix("10.8.0.1/24") {
		t.Errorf("ServerPrefix = %s", cfg.ServerPrefix())
	}
	if cfg.DNS != netip.MustParseAddr("1.1.1.1") {
		t.Errorf("DNS = %s", cfg.DNS)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("10.8.0.1:8080"),
		netip.MustParseAddrPort("127.0.0.1:8080"),
	}
	if len(cfg.Admin.Listen) != 2 || cfg.Admin.Listen[0] != want[0] || cfg.Admin.Listen[1] != want[1] {
		t.Errorf("Admin.Listen = %v", cfg.Admin.Listen)
	}
	if cfg.Admin.Endpoint != "203.0.113.10:51900" {
		t.Errorf("Admin.Endpoint = %q", cfg.Admin.Endpoint)
	}
	if cfg.KeepaliveSeconds != DefaultKeepalive {
		t.Errorf("KeepaliveSeconds = %d", cfg.KeepaliveSeconds)
	}
	if cfg.NAT.Enabled || cfg.NAT.StateDir != DefaultNATStateDir {
		t.Errorf("NAT = %+v, muốn tắt và stateDir mặc định", cfg.NAT)
	}
	if cfg.SessionTimeout != DefaultSessionTimeout*time.Second {
		t.Errorf("SessionTimeout = %s", cfg.SessionTimeout)
	}
}

func TestSessionTimeout(t *testing.T) {
	cfg, err := ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\nkeepaliveSeconds: 10\nsessionTimeoutSeconds: 20\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionTimeout != 20*time.Second {
		t.Fatalf("SessionTimeout = %s", cfg.SessionTimeout)
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.Port() != 51900 || cfg.TUN.Name != DefaultTUNName || cfg.TUN.MTU != DefaultMTU ||
		cfg.Network != netip.MustParsePrefix(DefaultNetwork) || cfg.DNS.IsValid() ||
		len(cfg.Admin.Listen) != 2 || cfg.Admin.Listen[0].Addr() != cfg.ServerIP() {
		t.Fatalf("mặc định sai: %+v", cfg)
	}
}

func TestInitLimit(t *testing.T) {
	cfg, err := ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := InitLimit{DefaultInitRate, DefaultInitBurst, DefaultInitGlobalRate, DefaultInitGlobalBurst}
	if cfg.InitLimit != want {
		t.Fatalf("mặc định = %+v", cfg.InitLimit)
	}
	cfg, err = ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\ninitLimit: {rate: 0.5, burst: 2, globalRate: 0, globalBurst: 0}\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InitLimit != (InitLimit{Rate: 0.5, Burst: 2}) {
		t.Fatalf("initLimit = %+v", cfg.InitLimit)
	}
}

func TestEnvOverrides(t *testing.T) {
	secret := strings.Repeat("s", 32)
	cfg, err := ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\nlisten: 0.0.0.0:1\n"), env(map[string]string{
		EnvListen:         "127.0.0.1:6000",
		EnvPrivateKeyFile: "/run/secret/key",
		EnvDB:             "/tmp/x.db",
		EnvDNS:            "9.9.9.9",
		EnvJWTSecret:      secret,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.String() != "127.0.0.1:6000" || cfg.PrivateKeyFile != "/run/secret/key" ||
		cfg.DB != "/tmp/x.db" || cfg.DNS.String() != "9.9.9.9" || cfg.Admin.JWTSecret != secret {
		t.Fatalf("env không ghi đè: %+v", cfg)
	}
}

func TestEmptyEnvDoesNotOverride(t *testing.T) {
	cfg, err := ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), env(map[string]string{EnvDB: ""}))
	if err != nil || cfg.DB != "d" {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
}

func TestInvalid(t *testing.T) {
	base := "privateKeyFile: k\ndb: d\n"
	tests := []struct {
		name, yaml string
		env        map[string]string
		wantMsg    string
	}{
		{"trường lạ", base + "lisen: x\n", nil, "lisen"},
		{"listen sai", base + "listen: abc\n", nil, "listen"},
		{"listen cổng 0", base + "listen: 0.0.0.0:0\n", nil, "cổng"},
		{"thiếu key", "db: d\n", nil, "privateKeyFile"},
		{"thiếu db", "privateKeyFile: k\n", nil, "db"},
		{"tên tun dài", base + "tun: {name: abcdefghijklmnop}\n", nil, "tun.name"},
		{"tên tun có /", base + "tun: {name: a/b}\n", nil, "tun.name"},
		{"mtu nhỏ", base + "tun: {mtu: 100}\n", nil, "tun.mtu"},
		{"network sai", base + "network: x\n", nil, "network"},
		{"network ipv6", base + "network: fd00::/64\n", nil, "IPv4"},
		{"network /31", base + "network: 10.8.0.0/31\n", nil, "/30"},
		{"network chưa mask", base + "network: 10.8.0.5/24\n", nil, "địa chỉ mạng"},
		{"dns ipv6", base + "dns: '::1'\n", nil, "dns"},
		{"keepalive 0", base + "keepaliveSeconds: 0\n", nil, "keepaliveSeconds"},
		{"timeout < 2 keepalive", base + "sessionTimeoutSeconds: 29\n", nil, "sessionTimeoutSeconds"},
		{"timeout quá lớn", base + "sessionTimeoutSeconds: 3601\n", nil, "sessionTimeoutSeconds"},
		{"initLimit rate 0", base + "initLimit: {rate: 0}\n", nil, "initLimit"},
		{"initLimit burst 0", base + "initLimit: {burst: 0}\n", nil, "initLimit"},
		{"initLimit global lệch", base + "initLimit: {globalRate: 0}\n", nil, "globalRate"},
		{"initLimit global âm", base + "initLimit: {globalRate: -1, globalBurst: -1}\n", nil, "globalRate"},
		{"admin public", base + "admin: {listen: [0.0.0.0:8080]}\n", nil, "D09"},
		{"admin sai", base + "admin: {listen: [x]}\n", nil, "admin.listen"},
		{"admin endpoint thiếu cổng", base + "admin: {endpoint: vpn.example.com}\n", nil, "admin.endpoint"},
		{"admin endpoint cổng sai", base + "admin: {endpoint: \"vpn.example.com:0\"}\n", nil, "admin.endpoint"},
		{"jwt ngắn", base, map[string]string{EnvJWTSecret: "short"}, EnvJWTSecret},
		{"yaml hỏng", "listen: [\n", nil, "YAML"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseServer(strings.NewReader(tt.yaml), env(tt.env))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, muốn ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Fatalf("err = %q, muốn chứa %q", err, tt.wantMsg)
			}
		})
	}
}

func TestReportsAllErrors(t *testing.T) {
	_, err := ParseServer(strings.NewReader("tun: {mtu: 1}\nnetwork: x\n"), nil)
	for _, want := range []string{"privateKeyFile", "db", "tun.mtu", "network"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("thiếu lỗi %q trong: %v", want, err)
		}
	}
}

func TestLoadServerMissingFile(t *testing.T) {
	if _, err := LoadServer(filepath.Join(t.TempDir(), "none.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadServerUsesEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte("privateKeyFile: k\ndb: d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvDNS, "8.8.8.8")
	cfg, err := LoadServer(p)
	if err != nil || cfg.DNS.String() != "8.8.8.8" {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	if _, err := LoadServer(writeTemp(t, "tun: {mtu: 1}\n")); err == nil || !strings.Contains(err.Error(), "server.yaml") {
		t.Fatalf("lỗi phải kèm đường dẫn file: %v", err)
	}
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNAT(t *testing.T) {
	base := "privateKeyFile: k\ndb: d\n"
	tests := []struct {
		name, yaml string
		want       NAT
		wantErr    string
	}{
		{"mặc định tắt", base, NAT{StateDir: DefaultNATStateDir}, ""},
		{"bật, tự dò WAN", base + "nat: {enabled: true}\n", NAT{Enabled: true, StateDir: DefaultNATStateDir}, ""},
		{"bật, đủ trường", base + "nat: {enabled: true, wanInterface: eth0, stateDir: /var/lib/veilnet/run}\n",
			NAT{Enabled: true, WANInterface: "eth0", StateDir: "/var/lib/veilnet/run"}, ""},
		{"cắt khoảng trắng", base + "nat: {wanInterface: ' ens3 '}\n", NAT{WANInterface: "ens3", StateDir: DefaultNATStateDir}, ""},
		{"wan dài quá", base + "nat: {enabled: true, wanInterface: abcdefghijklmnop}\n", NAT{}, "nat.wanInterface"},
		{"wan có /", base + "nat: {wanInterface: a/b}\n", NAT{}, "nat.wanInterface"},
		{"stateDir tương đối", base + "nat: {stateDir: run/veilnet}\n", NAT{}, "nat.stateDir"},
		{"trường lạ", base + "nat: {enable: true}\n", NAT{}, "enable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseServer(strings.NewReader(tt.yaml), nil)
			if tt.wantErr != "" {
				if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, muốn ErrInvalid chứa %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.NAT != tt.want {
				t.Fatalf("NAT = %+v, muốn %+v", cfg.NAT, tt.want)
			}
		})
	}
}
