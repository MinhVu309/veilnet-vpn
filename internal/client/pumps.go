package client

import (
	"context"
	"errors"
	"io"
)

// runPumps đóng cả hai đầu để hai vòng đọc thoát khi client dừng.
func runPumps(ctx context.Context, dev, conn io.ReadWriteCloser, cleanup, send, receive func() error) error {
	results := make(chan error, 2)
	go func() { results <- send() }()
	go func() { results <- receive() }()
	pending := 2
	var first error
	select {
	case first = <-results:
		pending--
	case <-ctx.Done():
	}
	if cleanup != nil {
		first = errors.Join(first, cleanup())
	}
	first = errors.Join(first, conn.Close(), dev.Close())
	for i := 0; i < pending; i++ {
		<-results //nolint:errcheck // Remaining workers report shutdown after both endpoints close.
	}
	return first
}

func writePacket(dst io.Writer, packet []byte) error {
	n, err := dst.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}
