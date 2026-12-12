//go:build !linux

package client

import (
	"context"
	"errors"
	"fmt"
)

// Manage hiện yêu cầu Linux.
func Manage(_ context.Context, _ string, _ func(error)) error {
	return fmt.Errorf("điều khiển client qua socket Unix: %w", errors.ErrUnsupported)
}

// Control hiện yêu cầu Linux.
func Control(_ context.Context, _ string) (string, error) {
	return "", fmt.Errorf("điều khiển client qua socket Unix: %w", errors.ErrUnsupported)
}
