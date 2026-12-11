package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
)

func writeFile(t *testing.T, name, body string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadPrivateKey(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enc := crypto.EncodeKey(kp.Private) + "\n"
	got, err := loadPrivateKey(writeFile(t, "ok.key", enc, 0o600))
	if err != nil || got.Public != kp.Public {
		t.Fatalf("khóa đúng: %v", err)
	}
	tests := []struct {
		name, body string
		perm       os.FileMode
		want       string
	}{
		{"quyền rộng", enc, 0o644, "0600"},
		{"base64 sai", "khong-phai-khoa", 0o600, "khóa riêng"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadPrivateKey(writeFile(t, "k", tc.body, tc.perm))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if _, err := loadPrivateKey(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("thiếu file: %v", err)
	}
}

func TestLoadPeers(t *testing.T) {
	a, _ := crypto.GenerateKeyPair()
	b, _ := crypto.GenerateKeyPair()
	body := "# lab\n\nclient-a " + crypto.EncodeKey(a.Public) + "\nclient-b " + crypto.EncodeKey(b.Public) + " 10.8.0.20\n"
	lookup, n, err := loadPeers(writeFile(t, "peers", body, 0o600))
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	d, err := lookup(context.Background(), b.Public)
	if err != nil || d.ID != "client-b" || d.StaticIP != netip.MustParseAddr("10.8.0.20") || !d.Enabled {
		t.Fatalf("client-b: %+v %v", d, err)
	}
	if _, err := lookup(context.Background(), [32]byte{1}); !errors.Is(err, server.ErrDeviceNotFound) {
		t.Fatalf("khóa lạ: %v", err)
	}
	bad := []struct{ name, body string }{
		{"thiếu khóa", "client-a\n"},
		{"khóa sai", "client-a xyz\n"},
		{"IP sai", "client-a " + crypto.EncodeKey(a.Public) + " 10.8.0\n"},
		{"trùng khóa", "x " + crypto.EncodeKey(a.Public) + "\ny " + crypto.EncodeKey(a.Public) + "\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := loadPeers(writeFile(t, "p", tc.body, 0o600)); err == nil || !strings.Contains(err.Error(), "--peers") {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if _, _, err := loadPeers(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("thiếu file: %v", err)
	}
}

func TestRunEncryptedBadInputs(t *testing.T) {
	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: "+filepath.Join(t.TempDir(), "none")+"\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	o := options{peersPath: writeFile(t, "peers", "", 0o600)}
	if err := runEncrypted(context.Background(), cfg, o, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("thiếu khóa: %v", err)
	}
	kp, _ := crypto.GenerateKeyPair()
	cfg.PrivateKeyFile = writeFile(t, "k", crypto.EncodeKey(kp.Private), 0o600)
	o.peersPath = filepath.Join(t.TempDir(), "none")
	if err := runEncrypted(context.Background(), cfg, o, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("thiếu peers: %v", err)
	}
}
