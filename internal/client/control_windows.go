package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"golang.org/x/sys/windows"
)

// Manage chạy ở foreground để Ctrl+C có thể hoàn tác route trước khi đóng Wintun.
func Manage(ctx context.Context, path string, ready func(error)) (result error) {
	var once sync.Once
	notify := func(err error) {
		if ready != nil {
			once.Do(func() { ready(err) })
		}
	}
	defer func() { notify(result) }()
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("hãy chạy VeilNet bằng quyền Administrator để mở Wintun")
	}

	// Chỉ cho phép một phiên chỉnh bảng định tuyến chung của máy.
	name, err := windows.UTF16PtrFromString("Global\\VeilNetClient")
	if err != nil {
		return err
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if handle != 0 {
		defer func() { _ = windows.CloseHandle(handle) }()
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errors.New("đã có một phiên VeilNet đang chạy")
	}
	if err != nil {
		return fmt.Errorf("khóa phiên VeilNet: %w", err)
	}

	err = runEncrypted(ctx, path, func(_ netip.Prefix, _ int) { notify(nil) })
	if err == nil {
		err = ctx.Err()
	}
	notify(err)
	return withoutCancellation(err)
}

// Control dành cho client chạy nền.
func Control(_ context.Context, _ string) (string, error) {
	return "", fmt.Errorf("client Windows chạy trong terminal, nhấn Ctrl+C để ngắt: %w", errors.ErrUnsupported)
}
