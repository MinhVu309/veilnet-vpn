//go:build windows

package main

import (
	"context"
	"sync"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
)

// windowsEngine chạy client ngay trong tiến trình GUI (client Windows chưa có chế độ nền).
type windowsEngine struct {
	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	connected bool
	lastErr   error
}

func newEngine() engine { return &windowsEngine{} }

func (e *windowsEngine) Up(ctx context.Context, path string) error {
	runCtx, cancel := context.WithCancel(context.Background())
	ready := make(chan error, 1)
	done := make(chan struct{})
	e.mu.Lock()
	e.cancel, e.done, e.connected, e.lastErr = cancel, done, false, nil
	e.mu.Unlock()
	go func() {
		defer close(done)
		err := client.Manage(runCtx, path, func(err error) {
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
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	e.mu.Lock()
	e.lastErr = nil
	e.mu.Unlock()
	return nil
}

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
