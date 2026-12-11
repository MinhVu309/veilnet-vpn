package client

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isTemporaryUDPError nhận diện lỗi endpoint UDP tạm thời từ WinSock.
func isTemporaryUDPError(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, windows.WSAECONNRESET)
}
