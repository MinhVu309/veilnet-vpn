package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
)

func writeConfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte("privateKeyFile: k\ndb: d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunVersionAndHelp(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), config.Version) {
		t.Fatalf("out = %q", out.String())
	}
	if err := run(context.Background(), []string{"-h"}, &out); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunEncryptedNeedsKey(t *testing.T) {
	err := run(context.Background(), []string{"-c", writeConfig(t)}, &bytes.Buffer{})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "khóa riêng") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunBadConfig(t *testing.T) {
	err := run(context.Background(), []string{"-c", filepath.Join(t.TempDir(), "none.yaml")}, &bytes.Buffer{})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunBadClientIP(t *testing.T) {
	err := run(context.Background(), []string{"-c", writeConfig(t), "--insecure-plain", "--plain-client-ip", "10.9.0.2"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "plain-client-ip") {
		t.Fatalf("err = %v", err)
	}
}

func TestPlainClientIP(t *testing.T) {
	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"", "10.8.0.2", true},
		{"10.8.0.50", "10.8.0.50", true},
		{"10.8.0.1", "", false},
		{"10.8.0.0", "", false},
		{"192.168.1.2", "", false},
		{"abc", "", false},
	}
	for _, tt := range tests {
		got, err := plainClientIP(cfg, tt.in)
		if (err == nil) != tt.ok || (tt.ok && got.String() != tt.want) {
			t.Errorf("plainClientIP(%q) = %v, %v", tt.in, got, err)
		}
	}
}
