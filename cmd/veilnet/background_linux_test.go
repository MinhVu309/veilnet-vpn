//go:build linux

package main

import (
	"os/exec"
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
