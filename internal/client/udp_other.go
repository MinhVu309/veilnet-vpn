//go:build !windows

package client

import (
	"errors"
	"syscall"
)

// isTemporaryUDPError nhận diện phản hồi ICMP khi endpoint UDP tạm thời chưa sẵn sàng.
func isTemporaryUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}
