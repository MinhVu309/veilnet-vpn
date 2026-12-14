// Package winnet chạy các lệnh IPv4 của Windows cho TUN và client.
package winnet

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// IPv4 gọi netsh từ thư mục hệ thống, truyền từng đối số riêng.
func IPv4(ctx context.Context, args ...string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args = append([]string{"interface", "ipv4"}, args...)
	out, err := exec.CommandContext(ctx, filepath.Join(dir, "netsh.exe"), args...).CombinedOutput() // #nosec G204 -- netsh hệ thống, đối số tách riêng.
	if err != nil {
		return fmt.Errorf("netsh %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
