//go:build linux

package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackgroundReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, script, want string
	}{
		{"sẵn sàng", "printf 'OK\\n' >&3", ""},
		{"daemon báo lỗi", "printf 'ERROR lỗi cấu hình\\n' >&3; exit 1", "lỗi cấu hình"},
		{"daemon thoát sớm", "exit 1", "client không báo sẵn sàng"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", tc.script) // #nosec G204 -- script cố định trong ca kiểm thử.
			err := startBackgroundCommand(t.Context(), cmd)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("lỗi readiness: %v", err)
			}
		})
	}
}

func TestBackgroundStartFailure(t *testing.T) {
	cmd := exec.Command(filepath.Join(t.TempDir(), "missing")) // #nosec G204 -- đường dẫn không tồn tại trong thư mục kiểm thử.
	if err := startBackgroundCommand(t.Context(), cmd); err == nil || !strings.Contains(err.Error(), "khởi động client chạy nền") {
		t.Fatalf("lỗi khởi động: %v", err)
	}
}

func TestBackgroundStartupCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := exec.Command("sleep", "30")
	if err := startBackgroundCommand(ctx, cmd); err == nil || !strings.Contains(err.Error(), "client không báo sẵn sàng") {
		t.Fatalf("lỗi hủy khởi động: %v", err)
	}
}
