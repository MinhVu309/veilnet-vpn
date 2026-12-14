package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/admin"
	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
)

// adminShutdownTimeout giới hạn thời gian chờ các request admin đang chạy khi dừng.
const adminShutdownTimeout = 5 * time.Second

// adminStarter bật admin API trên core đã dựng; trả hàm dừng (gọi đúng một lần).
type adminStarter func(ctx context.Context, core server.Core) (stop func() error, err error)

// newAdminStarter dựng adminStarter cho admin API + web admin (TR-06/TR-08)
// chạy chung tiến trình server (D09). Trả nil khi không bật được admin: chạy
// bằng --peers (không có store) hoặc thiếu VEILNET_JWT_SECRET.
func newAdminStarter(cfg *config.Server, st admin.Store, serverPub [32]byte, log *slog.Logger) adminStarter {
	if st == nil {
		return nil
	}
	if cfg.Admin.JWTSecret == "" {
		log.Warn("không bật admin API: chưa đặt " + config.EnvJWTSecret)
		return nil
	}
	return func(ctx context.Context, core server.Core) (func() error, error) {
		web, err := webFS(cfg.Admin.WebDir)
		if err != nil {
			return nil, err
		}
		h, err := admin.New(admin.Options{
			Store:           st,
			Core:            core,
			JWTSecret:       cfg.Admin.JWTSecret,
			ServerEndpoint:  cfg.Admin.Endpoint,
			ServerPublicKey: serverPub,
			VPNNetwork:      cfg.Network,
			TUNName:         cfg.TUN.Name,
			MTU:             cfg.TUN.MTU,
			WebFS:           web,
			Logger:          log.With("component", "admin"),
		})
		if err != nil {
			return nil, fmt.Errorf("admin: %w", err)
		}
		return serveAdmin(ctx, h, cfg.Admin.Listen, log)
	}
}

// webFS trả thư mục web admin đã build; dir trống thì trả nil để admin dùng
// trang tạm nhúng trong binary.
func webFS(dir string) (fs.FS, error) {
	if dir == "" {
		return nil, nil
	}
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
		return nil, fmt.Errorf("admin.webDir: không thấy index.html: %w", err)
	}
	return os.DirFS(dir), nil
}

// serveAdmin mở listener cho từng địa chỉ, phục vụ h và chạy bộ thu thập lưu
// lượng tới khi hàm dừng được gọi hoặc ctx bị hủy.
func serveAdmin(ctx context.Context, h *admin.Server, listen []netip.AddrPort, log *slog.Logger) (func() error, error) {
	var lns []net.Listener
	for _, ap := range listen {
		ln, err := net.Listen("tcp", ap.String())
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return nil, fmt.Errorf("admin: nghe %s: %w", ap, err)
		}
		lns = append(lns, ln)
	}

	cctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	srvs := make([]*http.Server, 0, len(lns))
	for _, ln := range lns {
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			BaseContext:       func(net.Listener) context.Context { return cctx },
		}
		srvs = append(srvs, srv)
		wg.Add(1)
		go func(ln net.Listener) {
			defer wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin API dừng bất thường", "listen", ln.Addr().String(), "err", err)
			}
		}(ln)
		log.Info("admin API đã chạy", "listen", ln.Addr().String())
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.RunTrafficCollector(cctx)
	}()

	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() {
			sctx, scancel := context.WithTimeout(context.Background(), adminShutdownTimeout)
			defer scancel()
			for _, srv := range srvs {
				stopErr = errors.Join(stopErr, srv.Shutdown(sctx))
			}
			cancel()
			wg.Wait()
		})
		return stopErr
	}
	return stop, nil
}
