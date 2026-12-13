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

	"github.com/MinhVu309/veilnet-vpn/internal/admin"
	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/ipam"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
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

// loadPeers đọc danh sách thiết bị cho lab khi không dùng store. Mỗi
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

// storeLookup bọc store.DeviceStore (TR-04) thành server.DeviceLookup.
func storeLookup(ds store.DeviceStore) server.DeviceLookup {
	return func(ctx context.Context, pub [32]byte) (server.DeviceInfo, error) {
		d, err := ds.GetDeviceByPublicKey(ctx, pub)
		if errors.Is(err, store.ErrNotFound) {
			return server.DeviceInfo{}, server.ErrDeviceNotFound
		}
		if err != nil {
			return server.DeviceInfo{}, err
		}
		return server.DeviceInfo{ID: d.ID, StaticIP: d.StaticIP, Enabled: d.Enabled}, nil
	}
}

// newInitLimiter dựng crypto.InitLimiter (VI-08) từ server.yaml.
func newInitLimiter(l config.InitLimit) (*crypto.InitLimiter, error) {
	c := crypto.DefaultInitLimiterConfig()
	c.Rate, c.Burst = l.Rate, l.Burst
	c.GlobalRate, c.GlobalBurst = l.GlobalRate, l.GlobalBurst
	lim, err := crypto.NewInitLimiter(c)
	if err != nil {
		return nil, fmt.Errorf("initLimit: %w", err)
	}
	return lim, nil
}

// devices là nguồn thiết bị server dùng: --peers (lab, không ghi lịch sử,
// không có admin API) hoặc SQLite ở cfg.DB (TR-07).
type devices struct {
	lookup server.DeviceLookup
	rec    server.SessionRecorder
	guard  crypto.TimestampGuard
	admin  admin.Store // nil khi chạy --peers
	desc   string
	close  func() error // đóng store sau khi server dừng
}

// deviceSource chọn nguồn thiết bị theo cờ --peers hoặc cfg.DB.
func deviceSource(ctx context.Context, cfg *config.Server, o options) (devices, error) {
	if o.peersPath != "" {
		lookup, n, err := loadPeers(o.peersPath)
		if err != nil {
			return devices{}, err
		}
		return devices{lookup: lookup, desc: fmt.Sprintf("--peers (%d thiết bị)", n), close: func() error { return nil }}, nil
	}
	st, err := store.OpenSQLiteContext(ctx, cfg.DB)
	if err != nil {
		return devices{}, fmt.Errorf("mở store %s: %w", cfg.DB, err)
	}
	return devices{
		lookup: storeLookup(st), rec: st, guard: store.NewTimestampGuard(st), admin: st,
		desc: "sqlite " + cfg.DB, close: st.Close,
	}, nil
}

// runEncrypted chạy server mã hóa: handshake thật (VI-05) + Router (VU-07/08).
func runEncrypted(ctx context.Context, cfg *config.Server, o options, log *slog.Logger) (err error) {
	local, err := loadPrivateKey(cfg.PrivateKeyFile)
	if err != nil {
		return err
	}
	limiter, err := newInitLimiter(cfg.InitLimit)
	if err != nil {
		return err
	}
	src, err := deviceSource(ctx, cfg, o)
	if err != nil {
		return err
	}
	// Đóng store sau cùng: Router.Run gọi Manager.Shutdown để ghi kết thúc
	// phiên, admin API cũng dừng trước khi serveEncryptedWithGuard trả về.
	defer func() { err = errors.Join(err, src.close()) }()
	dev, err := tun.OpenIPv4(cfg.TUN.Name, cfg.TUN.MTU, cfg.ServerPrefix())
	if err != nil {
		return fmt.Errorf("mở TUN: %w", err)
	}
	// NAT bật sau khi TUN tồn tại và dọn sau khi server dừng (kể cả khi lỗi).
	// defer này đăng ký sau closeStore nên chạy trước nó.
	teardownNAT, err := setupNAT(cfg, log)
	if err != nil {
		return errors.Join(err, dev.Close())
	}
	defer func() { err = errors.Join(err, teardownNAT()) }()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(cfg.Listen))
	if err != nil {
		return errors.Join(fmt.Errorf("mở UDP %s: %w", cfg.Listen, err), dev.Close())
	}
	log.Info("veilnet-server đã chạy (mã hóa)", "version", config.Version, "listen", cfg.Listen,
		"tun", dev.Name(), "server_ip", cfg.ServerPrefix(), "devices", src.desc,
		"public_key", crypto.EncodeKey(local.Public))
	// Admin nghe ở IP server trong VPN nên chỉ bật sau khi TUN đã có địa chỉ.
	startAdmin := newAdminStarter(cfg, src.admin, local.Public, log)
	return serveEncryptedWithGuard(ctx, cfg, local, src.lookup, src.rec, src.guard, limiter, conn, dev, log, startAdmin)
}

// serveEncrypted dựng Manager, CryptoHandshaker, Router trên conn/dev đã mở và
// chạy tới khi ctx bị hủy. Tách riêng để test được không cần TUN thật.
func serveEncrypted(ctx context.Context, cfg *config.Server, local crypto.KeyPair, lookup server.DeviceLookup,
	rec server.SessionRecorder, limiter server.InitLimiter, conn net.PacketConn, dev tun.Device, log *slog.Logger) error {
	return serveEncryptedWithGuard(ctx, cfg, local, lookup, rec, nil, limiter, conn, dev, log, nil)
}

func serveEncryptedWithGuard(ctx context.Context, cfg *config.Server, local crypto.KeyPair, lookup server.DeviceLookup,
	rec server.SessionRecorder, guard crypto.TimestampGuard, limiter server.InitLimiter, conn net.PacketConn, dev tun.Device, log *slog.Logger,
	startAdmin adminStarter) (err error) {
	pool, err := ipam.NewPool(cfg.Network)
	if err != nil {
		return errors.Join(fmt.Errorf("ipam: %w", err), conn.Close(), dev.Close())
	}
	mgr := server.NewManager(pool, rec, log)
	mgr.SessionTimeout = cfg.SessionTimeout
	hs, err := server.NewCryptoHandshaker(local, lookup, mgr, limiter, server.TunnelParams{
		Network:          cfg.Network,
		FullTunnel:       true,
		MTU:              uint16(cfg.TUN.MTU), // #nosec G115 -- config đã kiểm MTU trong 576..9000.
		DNS:              cfg.DNS,
		KeepaliveSeconds: cfg.KeepaliveSeconds,
	})
	if err != nil {
		return errors.Join(err, conn.Close(), dev.Close())
	}
	hs.SetTimestampGuard(guard)
	r, err := server.NewRouter(conn, dev, mgr, hs, cfg.Network, log)
	if err != nil {
		return errors.Join(err, conn.Close(), dev.Close())
	}
	if startAdmin != nil {
		stopAdmin, err := startAdmin(ctx, mgr)
		if err != nil {
			return errors.Join(err, conn.Close(), dev.Close())
		}
		// Dừng admin sau khi Router trả về, trước khi runEncrypted đóng store.
		defer func() { err = errors.Join(err, stopAdmin()) }()
	}
	err = r.Run(ctx)
	log.Info("veilnet-server dừng", "dropped", r.Dropped())
	return err
}
