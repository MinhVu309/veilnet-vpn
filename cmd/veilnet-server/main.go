// Command veilnet-server chạy server VeilNet.
//
// Chạy tunnel mã hóa (VU-07): handshake thật, nhiều client, định tuyến theo
// IP ảo. Thiết bị tra trong SQLite ở `db` của server.yaml (lịch sử phiên
// cũng ghi vào đó); trên lab có thể dùng --peers thay cho store. Lệnh con
// `admin create` tạo tài khoản quản trị.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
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
	configPath string
	peersPath  string
	verbose    bool
	version    bool
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("veilnet-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.configPath, "c", "server.yaml", "đường dẫn server.yaml")
	fs.StringVar(&o.peersPath, "peers", "", "LAB: file thiết bị `<id> <publicKey> [IP tĩnh]` mỗi dòng, dùng thay store SQLite")
	fs.BoolVar(&o.verbose, "v", false, "log chi tiết (debug)")
	fs.BoolVar(&o.version, "version", false, "in phiên bản rồi thoát")
	return o, fs.Parse(args)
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
	return runEncrypted(ctx, cfg, o, log)
}
