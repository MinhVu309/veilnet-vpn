package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
	"gopkg.in/yaml.v3"
)

// RunPlain starts the one-client Linux lab tunnel. Each UDP datagram carries one protocol DATA frame.
func RunPlain(ctx context.Context, path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- local operator selects the configuration with -c.
	if err != nil {
		return err
	}
	var cfg struct {
		Interface struct{ Name string }
		Server    struct{ Endpoint string }
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return errors.New("veilnet.yaml: invalid client configuration")
	}
	if cfg.Interface.Name == "" || cfg.Server.Endpoint == "" {
		return errors.New("veilnet.yaml: interface.name and server.endpoint are required")
	}
	_, port, err := net.SplitHostPort(cfg.Server.Endpoint)
	if err != nil || port == "" || port == "0" {
		return errors.New("veilnet.yaml: expected server.endpoint in host:port format")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", cfg.Server.Endpoint)
	if err != nil {
		return fmt.Errorf("connect UDP: %w", err)
	}
	dev, err := tun.OpenIPv4(cfg.Interface.Name, 1400, netip.MustParsePrefix("10.8.0.2/24"))
	if err != nil {
		_ = conn.Close()
		return err
	}
	return bridge(ctx, dev, conn, dev.MTU())
}

// bridge owns both endpoints. Closing them wakes both blocked reads on shutdown.
func bridge(ctx context.Context, dev, conn io.ReadWriteCloser, mtu int) error {
	results := make(chan error, 2)
	go func() { results <- sendPackets(conn, dev, mtu) }()
	go func() { results <- receivePackets(dev, conn, mtu) }()
	pending := 2
	var first error
	select {
	case first = <-results:
		pending--
	case <-ctx.Done():
	}
	_ = conn.Close()
	_ = dev.Close()
	for i := 0; i < pending; i++ {
		<-results //nolint:errcheck // Remaining workers report shutdown after both endpoints close.
	}
	return first
}

func sendPackets(dst io.Writer, src io.Reader, mtu int) error {
	payload := make([]byte, mtu+protocol.TagLen)
	frame := make([]byte, 0, mtu+protocol.MaxDataOverhead)
	for counter := uint64(0); ; counter++ {
		n, err := src.Read(payload[:mtu])
		if err != nil {
			return err
		}
		clear(payload[n : n+protocol.TagLen])
		msg := protocol.Data{Counter: counter, Ciphertext: payload[:n+protocol.TagLen]}
		if err := writePacket(dst, msg.AppendTo(frame[:0])); err != nil {
			return err
		}
	}
}

func receivePackets(dst io.Writer, src io.Reader, mtu int) error {
	buf := make([]byte, mtu+protocol.MaxDataOverhead+1)
	var zeroTag [protocol.TagLen]byte
	for {
		n, err := src.Read(buf)
		if err != nil {
			return err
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
			return err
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
