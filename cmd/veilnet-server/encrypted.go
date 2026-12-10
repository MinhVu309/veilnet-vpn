package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/ipam"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

// errKeyPerm: file khóa riêng cho người khác đọc được.
var errKeyPerm = errors.New("file khóa riêng phải có quyền 0600")

// loadPrivateKey đọc khóa riêng base64 từ file (chỉ chủ sở hữu được đọc).
func loadPrivateKey(path string) (crypto.KeyPair, error) {
	var kp crypto.KeyPair
	st, err := os.Stat(path)
	if err != nil {
		return kp, fmt.Errorf("khóa riêng: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return kp, fmt.Errorf("%w: %s đang %v", errKeyPerm, path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path) // #nosec G304 -- đường dẫn do quản trị viên cấu hình.
	if err != nil {
		return kp, fmt.Errorf("khóa riêng: %w", err)
	}
	if kp.Private, err = crypto.ParseKey(strings.TrimSpace(string(b))); err != nil {
		return kp, fmt.Errorf("khóa riêng %s: %w", path, err)
	}
	if kp.Public, err = crypto.PublicKeyFromPrivate(kp.Private); err != nil {
		return kp, fmt.Errorf("khóa riêng %s: %w", path, err)
	}
	return kp, nil
}

// loadPeers đọc danh sách thiết bị cho lab khi chưa có store (TR-07). Mỗi
// dòng: `<device-id> <publicKey base64> [IP tĩnh]`; dòng trống và `#` bỏ qua.
func loadPeers(path string) (server.DeviceLookup, int, error) {
	f, err := os.Open(path) // #nosec G304 -- đường dẫn do quản trị viên truyền qua cờ.
	if err != nil {
		return nil, 0, fmt.Errorf("--peers: %w", err)
	}
	defer func() { _ = f.Close() }()
	devices := map[[32]byte]server.DeviceInfo{}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) < 2 || len(fields) > 3 {
			return nil, 0, fmt.Errorf("--peers dòng %d: cần `<id> <publicKey> [IP tĩnh]`", line)
		}
		pub, err := crypto.ParseKey(fields[1])
		if err != nil {
			return nil, 0, fmt.Errorf("--peers dòng %d: %w", line, err)
		}
		d := server.DeviceInfo{ID: fields[0], Enabled: true}
		if len(fields) == 3 {
			if d.StaticIP, err = netip.ParseAddr(fields[2]); err != nil {
				return nil, 0, fmt.Errorf("--peers dòng %d: %w", line, err)
			}
		}
		if _, dup := devices[pub]; dup {
			return nil, 0, fmt.Errorf("--peers dòng %d: khóa công khai trùng", line)
		}
		devices[pub] = d
	}
	if err := sc.Err(); err != nil {
		return nil, 0, fmt.Errorf("--peers: %w", err)
	}
	lookup := func(_ context.Context, pub [32]byte) (server.DeviceInfo, error) {
		if d, ok := devices[pub]; ok {
			return d, nil
		}
		return server.DeviceInfo{}, server.ErrDeviceNotFound
	}
	return lookup, len(devices), nil
}

// runEncrypted chạy server mã hóa: handshake thật (VI-05) + Router (VU-07/08).
func runEncrypted(ctx context.Context, cfg *config.Server, o options, log *slog.Logger) error {
	if o.peersPath == "" {
		return errors.New("chưa có store thiết bị (TR-07): chạy kèm --peers <file> trên lab")
	}
	local, err := loadPrivateKey(cfg.PrivateKeyFile)
	if err != nil {
		return err
	}
	lookup, n, err := loadPeers(o.peersPath)
	if err != nil {
		return err
	}
	pool, err := ipam.NewPool(cfg.Network)
	if err != nil {
		return fmt.Errorf("ipam: %w", err)
	}
	mgr := server.NewManager(pool, nil, log) // TODO(TR-07): ghi lịch sử phiên vào store.
	mgr.SessionTimeout = cfg.SessionTimeout
	// TODO(VI-08): truyền crypto.InitLimiter (bật GlobalRate) khi #37 vào main.
	hs, err := server.NewCryptoHandshaker(local, lookup, mgr, nil, server.TunnelParams{
		Network:          cfg.Network,
		FullTunnel:       true,
		MTU:              uint16(cfg.TUN.MTU), // #nosec G115 -- config đã kiểm MTU trong 576..9000.
		DNS:              cfg.DNS,
		KeepaliveSeconds: cfg.KeepaliveSeconds,
	})
	if err != nil {
		return err
	}
	dev, err := tun.OpenIPv4(cfg.TUN.Name, cfg.TUN.MTU, cfg.ServerPrefix())
	if err != nil {
		return fmt.Errorf("mở TUN: %w", err)
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(cfg.Listen))
	if err != nil {
		return errors.Join(fmt.Errorf("mở UDP %s: %w", cfg.Listen, err), dev.Close())
	}
	r, err := server.NewRouter(conn, dev, mgr, hs, cfg.Network, log)
	if err != nil {
		return errors.Join(err, conn.Close(), dev.Close())
	}
	log.Info("veilnet-server đã chạy (mã hóa)", "version", config.Version, "listen", cfg.Listen,
		"tun", dev.Name(), "server_ip", cfg.ServerPrefix(), "peers", n,
		"public_key", crypto.EncodeKey(local.Public))
	err = r.Run(ctx)
	log.Info("veilnet-server dừng", "dropped", r.Dropped())
	return err
}
