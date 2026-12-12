//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
)

func startBackground(ctx context.Context, path string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("xác định binary VeilNet: %w", err)
	}
	cmd := exec.Command(exe, "__daemon", path) // #nosec G204 -- khởi động lại chính binary VeilNet.
	return startBackgroundCommand(ctx, cmd)
}

func startBackgroundCommand(ctx context.Context, cmd *exec.Cmd) error {
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("mở kênh báo khởi động: %w", err)
	}
	defer func() { _ = r.Close() }()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{w}
	if err := cmd.Start(); err != nil {
		return errors.Join(fmt.Errorf("khởi động client chạy nền: %w", err), w.Close())
	}
	_ = w.Close()
	stop := context.AfterFunc(ctx, func() { _ = r.Close() })
	defer stop()
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil || string(b) != "OK\n" {
		if ctx.Err() != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		waitErr := cmd.Wait()
		if strings.HasPrefix(string(b), "ERROR ") {
			return errors.New(strings.TrimSpace(string(b[6:])))
		}
		return errors.Join(errors.New("client không báo sẵn sàng"), err, waitErr)
	}
	return cmd.Process.Release()
}

func backgroundChild(ctx context.Context, path string) error {
	pipe := os.NewFile(3, "readiness")
	defer func() { _ = pipe.Close() }()
	info, err := pipe.Stat()
	if err != nil {
		return fmt.Errorf("kiểm tra kênh báo khởi động: %w", err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("kênh báo khởi động phải là pipe")
	}
	return client.Manage(ctx, path, func(err error) {
		if err == nil {
			_, _ = fmt.Fprintln(pipe, "OK")
		} else {
			_, _ = fmt.Fprintln(pipe, "ERROR", err)
		}
		_ = pipe.Close()
	})
}
