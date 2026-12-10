// Command veilnet-server chạy server VeilNet.
//
// Mặc định chạy chế độ mã hóa (VU-07): handshake thật, nhiều client, định
// tuyến theo IP ảo. Thiết bị tra trong SQLite ở `db` của server.yaml (lịch sử
// phiên cũng ghi vào đó); trên lab có thể dùng --peers thay cho store. Chế
// độ thô --insecure-plain (VU-05) còn giữ tới khi nghiệm thu tunnel mã hóa
// trên lab rồi mới xóa. Lệnh con `admin create` tạo tài khoản quản trị.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stderr)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "veilnet-server:", err)
		os.Exit(1)
	}
}

type options struct {
	configPath    string
	insecurePlain bool
	plainClientIP string
	peersPath     string
	verbose       bool
	version       bool
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("veilnet-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.configPath, "c", "server.yaml", "đường dẫn server.yaml")
	fs.BoolVar(&o.insecurePlain, "insecure-plain", false, "CHỈ DÙNG TRÊN LAB: chuyển gói không mã hóa (tuần 1)")
	fs.StringVar(&o.plainClientIP, "plain-client-ip", "", "IP ảo tĩnh của client ở chế độ plaintext (mặc định: địa chỉ .2 của dải mạng)")
	fs.StringVar(&o.peersPath, "peers", "", "LAB: file thiết bị `<id> <publicKey> [IP tĩnh]` mỗi dòng, dùng thay store SQLite")
	fs.BoolVar(&o.verbose, "v", false, "log chi tiết (debug)")
	fs.BoolVar(&o.version, "version", false, "in phiên bản rồi thoát")
	return o, fs.Parse(args)
}

// plainClientIP trả IP client cho chế độ plaintext và kiểm nó nằm trong dải mạng.
func plainClientIP(cfg *config.Server, flagValue string) (netip.Addr, error) {
	ip := cfg.ServerIP().Next()
	if flagValue != "" {
		a, err := netip.ParseAddr(flagValue)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("--plain-client-ip: %w", err)
		}
		ip = a
	}
	if !cfg.Network.Contains(ip) || ip == cfg.ServerIP() || ip == cfg.Network.Addr() {
		return netip.Addr{}, fmt.Errorf("--plain-client-ip %s phải là IP client trong %s", ip, cfg.Network)
	}
	return ip, nil
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "admin" {
		return runAdmin(args[1:], os.Stdin, os.Stdout, stderr)
	}
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if o.version {
		_, err := fmt.Fprintln(stderr, "veilnet-server", config.Version)
		return err
	}
	level := slog.LevelInfo
	if o.verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := config.LoadServer(o.configPath)
	if err != nil {
		return err
	}
	if !o.insecurePlain {
		return runEncrypted(ctx, cfg, o, log)
	}
	clientIP, err := plainClientIP(cfg, o.plainClientIP)
	if err != nil {
		return err
	}
	log.Warn("CHẾ ĐỘ PLAINTEXT: gói đi qua tunnel KHÔNG được mã hóa, chỉ dùng trên lab")

	dev, err := tun.OpenIPv4(cfg.TUN.Name, cfg.TUN.MTU, cfg.ServerPrefix())
	if err != nil {
		return fmt.Errorf("mở TUN: %w", err)
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(cfg.Listen))
	if err != nil {
		return errors.Join(fmt.Errorf("mở UDP %s: %w", cfg.Listen, err), dev.Close())
	}
	srv, err := server.NewPlain(conn, dev, clientIP, log)
	if err != nil {
		return errors.Join(err, conn.Close(), dev.Close())
	}
	log.Info("veilnet-server đã chạy", "version", config.Version, "listen", cfg.Listen,
		"tun", dev.Name(), "server_ip", cfg.ServerPrefix(), "client_ip", clientIP)
	err = srv.Run(ctx)
	st := srv.Stats()
	log.Info("veilnet-server dừng", "rx_packets", st.RxPackets, "tx_packets", st.TxPackets, "dropped", st.Dropped)
	return err
}
