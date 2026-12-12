//go:build linux

package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const controlDir = "/run/veilnet-client"
const controlSocket = controlDir + "/client.sock"

// Manage chạy phiên và phục vụ status/down qua socket Unix cục bộ.
func Manage(ctx context.Context, path string, ready func(error)) error {
	if ready == nil {
		ready = func(error) {}
	}
	return manage(ctx, controlDir, controlSocket, resolverForControl(controlDir).restore, ready, func(ctx context.Context, announce func(netip.Prefix, int)) error {
		return runEncrypted(ctx, path, announce)
	})
}

func manage(ctx context.Context, dir, socket string, recoverDNS func() error, ready func(error), run func(context.Context, func(netip.Prefix, int)) error) error {
	var once sync.Once
	notifyReady := func(err error) { once.Do(func() { ready(err) }) }
	listener, release, err := openControl(dir, socket, recoverDNS)
	if err != nil {
		notifyReady(err)
		return err
	}
	defer release()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var state atomic.Value
	state.Store("Đang kết nối")
	done := make(chan struct{})
	final := make(chan struct{})
	var result error
	go func() {
		defer close(final)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serveCommand(conn, &state, cancel, done, func() error { return result })
		}
	}()
	result = run(ctx, func(prefix netip.Prefix, mtu int) {
		state.Store(fmt.Sprintf("Đã kết nối · IP %s · MTU %d", prefix, mtu))
		notifyReady(nil)
	})
	if state.Load() == "Đang kết nối" {
		if result == nil {
			result = context.Cause(ctx)
		}
	} else {
		err := recordSessionOutcome(dir, withoutCancellation(result))
		if err != nil {
			result = errors.Join(result, fmt.Errorf("lưu lỗi phiên client: %w", err))
		}
	}
	notifyReady(result)
	close(done)
	_ = listener.Close()
	<-final
	return result
}

func lockControl(dir string) (func(), error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("tạo thư mục điều khiển: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("kiểm tra thư mục điều khiển: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("thư mục điều khiển phải có quyền 0700")
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600) // #nosec G304 -- tệp khóa nằm trong thư mục điều khiển cục bộ.
	if err != nil {
		return nil, fmt.Errorf("mở khóa client: %w", err)
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("đã có client giữ khóa điều khiển: %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

func openControl(dir, socket string, recoverDNS func() error) (net.Listener, func(), error) {
	unlock, err := lockControl(dir)
	if err != nil {
		return nil, nil, err
	}
	if err := recoverDNS(); err != nil {
		unlock()
		return nil, nil, fmt.Errorf("khôi phục DNS trước khi up: %w", err)
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			unlock()
			return nil, nil, errors.New("đường dẫn điều khiển đang được một tệp khác sử dụng")
		}
		if err := os.Remove(socket); err != nil {
			unlock()
			return nil, nil, fmt.Errorf("dọn socket cũ: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		unlock()
		return nil, nil, fmt.Errorf("kiểm tra socket điều khiển: %w", err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		unlock()
		return nil, nil, fmt.Errorf("mở socket điều khiển: %w", err)
	}
	if err := recordSessionOutcome(dir, nil); err != nil {
		_ = l.Close()
		unlock()
		return nil, nil, fmt.Errorf("xóa lỗi phiên trước: %w", err)
	}
	return l, func() { _ = l.Close(); unlock() }, nil
}

func serveCommand(conn net.Conn, state *atomic.Value, cancel context.CancelFunc, done <-chan struct{}, result func() error) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	scan := bufio.NewScanner(io.LimitReader(conn, 32))
	if !scan.Scan() {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	switch scan.Text() {
	case "status":
		_, _ = fmt.Fprintln(conn, state.Load())
	case "down":
		cancel()
		<-done
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err := withoutCancellation(result()); err != nil {
			_, _ = fmt.Fprintln(conn, "Lỗi: "+err.Error())
			return
		}
		_, _ = fmt.Fprintln(conn, "Đã ngắt kết nối")
	}
}

// Control gửi lệnh quản trị tới client đang chạy.
func Control(ctx context.Context, action string) (string, error) {
	return callControl(ctx, controlSocket, action, resolverForControl(controlDir).restore)
}

func callControl(ctx context.Context, socket, action string, recoverDNS func() error) (string, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
		return inactiveControl(filepath.Dir(socket), action, recoverDNS)
	}
	if err != nil {
		return "", fmt.Errorf("kết nối socket điều khiển: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return "", fmt.Errorf("đặt hạn lệnh điều khiển: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := fmt.Fprintln(conn, action); err != nil {
		return "", fmt.Errorf("gửi lệnh điều khiển: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil {
		return "", fmt.Errorf("đọc kết quả điều khiển: %w", err)
	}
	repl := strings.TrimSpace(string(b))
	if repl == "" {
		return "", errors.New("client không trả kết quả điều khiển")
	}
	if strings.HasPrefix(repl, "Lỗi: ") {
		return "", errors.New(repl)
	}
	return repl, nil
}

func inactiveControl(dir, action string, recoverDNS func() error) (string, error) {
	const inactive = "Đã ngắt kết nối"
	if action == "down" {
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return inactive, nil
		}
		unlock, err := lockControl(dir)
		if err != nil {
			return "", err
		}
		defer unlock()
		if err := recoverDNS(); err != nil {
			return "", fmt.Errorf("khôi phục DNS sau khi client dừng: %w", err)
		}
		return inactive, nil
	}
	file, err := openRegular(filepath.Join(dir, "last-error"), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return inactive, nil
	}
	if err != nil {
		return "", fmt.Errorf("mở lỗi phiên gần nhất: %w", err)
	}
	defer func() { _ = file.Close() }()
	last, err := io.ReadAll(io.LimitReader(file, 2048))
	if err != nil {
		return "", fmt.Errorf("đọc lỗi phiên gần nhất: %w", err)
	}
	return inactive + " · Lỗi gần nhất: " + string(last), nil
}

func recordSessionOutcome(dir string, err error) error {
	path := filepath.Join(dir, "last-error")
	if err == nil {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	file, openErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600) // #nosec G304 -- tệp trạng thái trong thư mục điều khiển riêng.
	if openErr != nil {
		return openErr
	}
	_, writeErr := fmt.Fprint(file, err)
	return errors.Join(writeErr, file.Close())
}

// Bỏ lỗi hủy phiên dự kiến, nhưng giữ lại lỗi route/DNS ghép bằng errors.Join.
func withoutCancellation(err error) error {
	if !errors.Is(err, context.Canceled) {
		return err
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var remaining error
		for _, cause := range joined.Unwrap() {
			remaining = errors.Join(remaining, withoutCancellation(cause))
		}
		return remaining
	}
	return withoutCancellation(errors.Unwrap(err))
}
