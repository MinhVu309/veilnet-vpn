//go:build windows

package main

import (
	"context"
	"sync"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
)

// windowsEngine chạy client ngay trong tiến trình GUI (client Windows chưa có chế độ nền).
type windowsEngine struct {
	manage func(ctx context.Context, path string, ready func(error)) error

	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	connected bool
	lastErr   error
}

func newEngine() engine { return &windowsEngine{manage: client.Manage} }

func (e *windowsEngine) Up(ctx context.Context, path string) error {
	runCtx, cancel := context.WithCancel(context.Background())
	ready := make(chan error, 1)
	done := make(chan struct{})
	e.mu.Lock()
	e.cancel, e.done, e.connected, e.lastErr = cancel, done, false, nil
	e.mu.Unlock()
	go func() {
		defer close(done)
		err := e.manage(runCtx, path, func(err error) {
			e.mu.Lock()
			e.connected = err == nil
			e.mu.Unlock()
			ready <- err
		})
		e.mu.Lock()
		e.connected, e.lastErr = false, err
		e.mu.Unlock()
	}()
	select {
	case err := <-ready:
		return err
	case <-ctx.Done():
		cancel()
		<-done
		return ctx.Err()
	}
}

func (e *windowsEngine) Down(ctx context.Context) error {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.mu.Unlock()
	if cancel == nil {
		return nil
	}
	select {
	case <-done: // Client đã tự dừng, lỗi cũ không phải lỗi của lần tắt này.
		e.mu.Lock()
		e.lastErr = nil
		e.mu.Unlock()
		return nil
	default:
	}
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	// Manage đã bỏ lỗi do hủy; lỗi còn lại là chưa trả lại được route, DNS hoặc adapter.
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.lastErr
	e.lastErr = nil
	return err
}

// Close ngắt tunnel trước khi tiến trình thoát, nếu không route /32 tới server còn sót lại.
func (e *windowsEngine) Close(ctx context.Context) error { return e.Down(ctx) }

func (e *windowsEngine) Status(context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.connected:
		return "Đã kết nối", nil
	case e.lastErr != nil:
		return "Đã ngắt kết nối · Lỗi gần nhất: " + e.lastErr.Error(), nil
	default:
		return "Đã ngắt kết nối", nil
	}
}
