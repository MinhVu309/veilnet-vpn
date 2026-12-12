//go:build !linux

package main

import (
	"context"
	"errors"
	"fmt"
)

func startBackground(_ context.Context, _ string) error {
	return fmt.Errorf("chạy client nền: %w", errors.ErrUnsupported)
}

func backgroundChild(_ context.Context, _ string) error {
	return fmt.Errorf("chạy client nền: %w", errors.ErrUnsupported)
}
