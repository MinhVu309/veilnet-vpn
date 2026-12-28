//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeManage giả client.Manage: kết nối ngay, dừng khi bị hủy hoặc khi server ngắt.
func fakeManage(kick <-chan error, restoreErr error, cleaned *bool) func(context.Context, string, func(error)) error {
	return func(ctx context.Context, _ string, ready func(error)) error {
		ready(nil)
		select {
		case err := <-kick:
			return err
		case <-ctx.Done():
			time.Sleep(20 * time.Millisecond) // netsh trả lại route và DNS.
			*cleaned = true
			return restoreErr
		}
	}
}

func TestWindowsCloseWaitsForCleanup(t *testing.T) {
	var cleaned bool
	e := &windowsEngine{manage: fakeManage(nil, nil, &cleaned)}
	if err := e.Up(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.Status(t.Context()); s != "Đã kết nối" {
		t.Fatalf("trạng thái %q", s)
	}
	if err := e.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !cleaned {
		t.Fatal("Close trả về trước khi client trả lại route và DNS")
	}
}

func TestWindowsDownReportsRestoreError(t *testing.T) {
	var cleaned bool
	want := errors.New("netsh delete route: lỗi")
	e := &windowsEngine{manage: fakeManage(nil, want, &cleaned)}
	if err := e.Up(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if err := e.Down(t.Context()); !errors.Is(err, want) {
		t.Fatalf("Down = %v, muốn báo lỗi khôi phục mạng", err)
	}
	if s, _ := e.Status(t.Context()); s != "Đã ngắt kết nối" {
		t.Fatalf("trạng thái %q", s)
	}
}

func TestWindowsServerDisconnect(t *testing.T) {
	var cleaned bool
	kick := make(chan error, 1)
	e := &windowsEngine{manage: fakeManage(kick, nil, &cleaned)}
	if err := e.Up(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	kick <- errors.New("server đã ngắt phiên VeilNet")
	<-e.done
	if s, _ := e.Status(t.Context()); !strings.HasSuffix(s, "Lỗi gần nhất: server đã ngắt phiên VeilNet") {
		t.Fatalf("trạng thái %q", s)
	}
	if err := e.Down(t.Context()); err != nil {
		t.Fatalf("tắt khi client đã dừng: %v", err)
	}
}

func TestWindowsCancelWhileConnecting(t *testing.T) {
	stopped := false
	e := &windowsEngine{manage: func(ctx context.Context, _ string, ready func(error)) error {
		<-ctx.Done()
		stopped = true
		ready(ctx.Err())
		return nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.Up(ctx, ""); !errors.Is(err, context.Canceled) || !stopped {
		t.Fatalf("Up = %v, client đã dừng: %v", err, stopped)
	}
	if s, _ := e.Status(t.Context()); s != "Đã ngắt kết nối" {
		t.Fatalf("trạng thái %q", s)
	}
}

func TestReadInterfaceStatsWindows(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("máy không có giao diện mạng")
	}
	for _, i := range ifaces {
		if _, _, ok := readInterfaceStats(i.Name); !ok {
			t.Errorf("không đọc được bộ đếm của %q", i.Name)
		}
	}
	if _, _, ok := readInterfaceStats("veilnet-khong-co"); ok {
		t.Error("giao diện không tồn tại mà vẫn ok")
	}
}
