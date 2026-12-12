package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// RunPlain chạy tunnel plaintext một client trong lab Linux.
func RunPlain(ctx context.Context, path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	prefix := cfg.Interface.Address
	if !prefix.IsValid() {
		prefix = netip.MustParsePrefix("10.8.0.2/24")
	}
	mtu := cfg.Interface.MTU
	if mtu == 0 {
		mtu = 1400
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp4", cfg.Server.Endpoint)
	if err != nil {
		return fmt.Errorf("kết nối UDP: %w", err)
	}
	dev, err := tun.OpenIPv4(cfg.Interface.Name, mtu, prefix)
	if err != nil {
		return errors.Join(fmt.Errorf("mở TUN plaintext: %w", err), conn.Close())
	}
	return bridge(ctx, dev, conn, dev.MTU())
}

func bridge(ctx context.Context, dev, conn io.ReadWriteCloser, mtu int) error {
	return runPumps(ctx, dev, conn, nil,
		func() error { return sendPackets(conn, dev, mtu) },
		func() error { return receivePackets(dev, conn, mtu) })
}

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

func sendPackets(dst io.Writer, src io.Reader, mtu int) error {
	payload := make([]byte, mtu+protocol.TagLen)
	frame := make([]byte, 0, mtu+protocol.MaxDataOverhead)
	var counter uint64
	for {
		n, err := src.Read(payload[:mtu])
		if errors.Is(err, io.ErrShortBuffer) {
			continue
		}
		if err != nil {
			return fmt.Errorf("đọc TUN plaintext: %w", err)
		}
		clear(payload[n : n+protocol.TagLen])
		msg := protocol.Data{Counter: counter, Ciphertext: payload[:n+protocol.TagLen]}
		if err := writePacket(dst, msg.AppendTo(frame[:0])); err != nil && !isTemporaryUDPError(err) {
			return fmt.Errorf("gửi DATA plaintext: %w", err)
		}
		counter++
	}
}

func receivePackets(dst io.Writer, src io.Reader, mtu int) error {
	buf := make([]byte, mtu+protocol.MaxDataOverhead+1)
	var zeroTag [protocol.TagLen]byte
	for {
		n, err := src.Read(buf)
		if isTemporaryUDPError(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("nhận DATA plaintext: %w", err)
		}
		if n == len(buf) {
			continue
		}
		msg, err := protocol.Decode(buf[:n])
		data, ok := msg.(*protocol.Data)
		if err != nil || !ok || data.ReceiverIndex != 0 {
			continue
		}
		end := len(data.Ciphertext) - protocol.TagLen
		if end == 0 || !bytes.Equal(data.Ciphertext[end:], zeroTag[:]) {
			continue
		}
		if err := writePacket(dst, data.Ciphertext[:end]); err != nil {
			return fmt.Errorf("ghi TUN plaintext: %w", err)
		}
	}
}

func writePacket(dst io.Writer, packet []byte) error {
	n, err := dst.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}
