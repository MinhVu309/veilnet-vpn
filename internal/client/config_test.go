package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"gopkg.in/yaml.v3"
)

func TestClientConfig(t *testing.T) {
	for _, tt := range []struct {
		name, contents, want string
	}{
		{"hợp lệ", "interface: {name: veilnet0, address: 10.8.0.7/24, mtu: 1300}\nserver: {endpoint: '127.0.0.1:51900'}", ""},
		{"thiếu tên", "server: {endpoint: '127.0.0.1:51900'}", "interface.name"},
		{"tên giống tùy chọn", "interface: {name: --help}\nserver: {endpoint: '127.0.0.1:51900'}", "interface.name"},
		{"tên quá dài", "interface: {name: veilnet012345678}\nserver: {endpoint: '127.0.0.1:51900'}", "interface.name"},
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

func TestSecureKeys(t *testing.T) {
	local, err := veilcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := veilcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	private := veilcrypto.EncodeKey(local.Private)
	public := veilcrypto.EncodeKey(peer.Public)
	for _, tt := range []struct {
		name, inline, keyFile, fileContents, serverKey, want string
		fileMode                                             os.FileMode
	}{
		{name: "khóa trong YAML", inline: private, serverKey: public},
		{name: "đường dẫn tương đối", keyFile: "keys/client.key", fileContents: private + "\n", serverKey: public, fileMode: 0o600},
		{name: "quyền 0644", keyFile: "keys/client.key", fileContents: private, serverKey: public, fileMode: 0o644, want: "chỉ chủ sở hữu"},
		{name: "hai nguồn khóa", inline: private, keyFile: "keys/client.key", serverKey: public, want: "cần đúng một"},
		{name: "thiếu nguồn khóa", serverKey: public, want: "cần đúng một"},
		{name: "base64 khóa riêng sai", inline: "không phải base64", serverKey: public, want: "khóa riêng client phải là khóa base64"},
		{name: "base64 khóa server sai", inline: private, serverKey: "www?", want: "server.publicKey"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fileMode == 0o644 && runtime.GOOS == "windows" {
				t.Skip("Windows dùng ACL thay cho quyền POSIX")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "veilnet.yaml")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.fileContents != "" {
				keyPath := filepath.Join(dir, filepath.FromSlash(tt.keyFile))
				if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(keyPath, []byte(tt.fileContents), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(keyPath, tt.fileMode); err != nil {
					t.Fatal(err)
				}
			}
			var cfg clientConfig
			cfg.Interface.PrivateKey = tt.inline
			cfg.Interface.PrivateKeyFile = tt.keyFile
			cfg.Server.PublicKey = tt.serverKey
			pair, server, err := secureKeys(path, cfg)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), private) {
					t.Fatal("không nhận lỗi đã khử thông tin khóa như mong đợi")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if pair != local || server != peer.Public {
				t.Fatal("khóa trả về không khớp khóa thử")
			}
		})
	}
}
