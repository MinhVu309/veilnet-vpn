//go:build !linux && !windows

package main

import (
	"context"
	"errors"
)

// otherEngine cho phép mở giao diện trên macOS để xem bố cục; client chỉ chạy trên Linux/Windows.
type otherEngine struct{}

func newEngine() engine { return otherEngine{} }

var errUnsupported = errors.New("client VeilNet chỉ chạy trên Linux và Windows")

func (otherEngine) Up(context.Context, string) error { return errUnsupported }

func (otherEngine) Down(context.Context) error { return nil }

func (otherEngine) Close(context.Context) error { return nil }

func (otherEngine) Status(context.Context) (string, error) { return "Đã ngắt kết nối", nil }
