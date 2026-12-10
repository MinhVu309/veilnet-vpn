package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestClientConfig(t *testing.T) {
	for _, tt := range []struct {
		name, contents, want string
	}{
		{"hợp lệ", "interface: {name: veilnet0, address: 10.8.0.7/24, mtu: 1300}\nserver: {endpoint: '127.0.0.1:51900'}", ""},
		{"thiếu tên", "server: {endpoint: '127.0.0.1:51900'}", "interface.name"},
		{"cổng 0", "interface: {name: veilnet0}\nserver: {endpoint: '127.0.0.1:0'}", "server.endpoint"},
		{"sai kiểu", "interface: {name: veilnet0}\nserver: {endpoint: 127.0.0.1:51900}\nrouting: demo-secret", "YAML"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "veilnet.yaml")
			if err := os.WriteFile(path, []byte(tt.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				cfg, err := loadConfig(path)
				if err != nil || cfg.Interface.Address.String() != "10.8.0.7/24" || cfg.Interface.MTU != 1300 {
					t.Fatalf("cấu hình: %+v, %v", cfg.Interface.Address, err)
				}
				return
			}
			err := RunPlain(t.Context(), path)
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "demo-secret") {
				t.Fatalf("lỗi cấu hình: %v", err)
			}
			if tt.want == "YAML" {
				var cause *yaml.TypeError
				if !errors.As(err, &cause) {
					t.Fatal("mất nguyên nhân YAML")
				}
			}
		})
	}
	err := RunEncrypted(context.Background(), filepath.Join(t.TempDir(), "missing.yaml"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("thiếu cấu hình: %v", err)
	}
}
