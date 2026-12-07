package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	"github.com/MinhVu309/veilnet-vpn/internal/tun"
	"gopkg.in/yaml.v3"
)

// RunPlain starts the one-client Linux lab tunnel. Each UDP payload is one IP packet.
func RunPlain(ctx context.Context, path string) error {
	data, err := os.ReadFile(path)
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
	copyPackets := func(dst io.Writer, src io.Reader) {
		buf := make([]byte, mtu+1)
		for {
			n, err := src.Read(buf)
			if err != nil {
				results <- err
				return
			}
			if n == 0 || n > mtu {
				continue
			}
			written, err := dst.Write(buf[:n])
			if err == nil && written != n {
				err = io.ErrShortWrite
			}
			if err != nil {
				results <- err
				return
			}
		}
	}
	go copyPackets(conn, dev)
	go copyPackets(dev, conn)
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
		<-results
	}
	return first
}
