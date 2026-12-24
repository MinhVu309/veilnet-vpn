//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
)

// linuxEngine gọi `veilnet up` (chạy nền) và nói chuyện với client qua socket điều khiển.
type linuxEngine struct{ bin string }

func newEngine() engine { return linuxEngine{bin: findVeilnet()} }

// findVeilnet tìm binary CLI: biến VEILNET_BIN, cùng thư mục với GUI, rồi PATH.
func findVeilnet() string {
	if p := os.Getenv("VEILNET_BIN"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "veilnet")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("veilnet"); err == nil {
		return p
	}
	return "veilnet"
}

func (e linuxEngine) Up(ctx context.Context, path string) error {
	if os.Geteuid() != 0 {
		return errors.New("cần chạy VeilNet GUI bằng quyền root để mở TUN")
	}
	cmd := exec.CommandContext(ctx, e.bin, "up", "-c", path) // #nosec G204 -- binary VeilNet và file do người dùng chọn.
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("chạy veilnet up: %w", err)
		}
		return errors.New(msg)
	}
	return nil
}

func (linuxEngine) Down(ctx context.Context) error {
	_, err := client.Control(ctx, "down")
	return err
}

// Close không ngắt tunnel: client chạy nền độc lập với GUI.
func (linuxEngine) Close(context.Context) error { return nil }

func (linuxEngine) Status(ctx context.Context) (string, error) {
	return client.Control(ctx, "status")
}
