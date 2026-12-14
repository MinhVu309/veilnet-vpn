// Command veilnet chạy client VeilNet và công cụ khóa.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
	"github.com/MinhVu309/veilnet-vpn/internal/config"
	veilnetcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

func run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprintln(stdout, "veilnet", config.Version)
		return err
	}
	switch args[0] {
	case "up":
		flags := flag.NewFlagSet("up", flag.ContinueOnError)
		path := flags.String("c", "veilnet.yaml", "tệp cấu hình client")
		foreground := flags.Bool("foreground", false, "chạy foreground, Ctrl+C để ngắt")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("lệnh up không nhận đối số vị trí")
		}
		if runtime.GOOS == "windows" {
			return client.Manage(ctx, *path, func(err error) {
				if err == nil {
					_, _ = fmt.Fprintln(stdout, "Đã kết nối VeilNet. Nhấn Ctrl+C để ngắt.")
				}
			})
		}
		if *foreground {
			return client.Manage(ctx, *path, nil)
		}
		return startBackground(ctx, *path)
	case "status", "down":
		if len(args) != 1 {
			return fmt.Errorf("lệnh %s không nhận đối số", args[0])
		}
		out, err := client.Control(ctx, args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, out)
		return err
	case "__daemon":
		if len(args) != 2 {
			return errors.New("thiếu đường dẫn cấu hình")
		}
		return backgroundChild(ctx, args[1])
	case "genkey":
		pair, err := veilnetcrypto.GenerateKeyPair()
		if err != nil {
			return fmt.Errorf("genkey: %w", err)
		}
		_, err = fmt.Fprintln(stdout, veilnetcrypto.EncodeKey(pair.Private))
		return err
	case "pubkey":
		input, err := io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("pubkey: %w", err)
		}
		if len(input) == 0 {
			return errors.New("usage: echo <private-key-base64> | veilnet pubkey")
		}
		private, err := veilnetcrypto.ParseKey(strings.TrimSpace(string(input)))
		if err != nil {
			return fmt.Errorf("pubkey: %w", err)
		}
		public, err := veilnetcrypto.PublicKeyFromPrivate(private)
		if err != nil {
			return fmt.Errorf("pubkey: %w", err)
		}
		_, err = fmt.Fprintln(stdout, veilnetcrypto.EncodeKey(public))
		return err
	default:
		return errors.New("cách dùng: veilnet up -c veilnet.yaml [--foreground] | down | status | genkey | pubkey")
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
