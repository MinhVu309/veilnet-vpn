// Command veilnet runs the VeilNet client and key utilities.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
	"github.com/MinhVu309/veilnet-vpn/internal/config"
	veilnetcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Println("veilnet", config.Version)
		return nil
	}
	switch args[0] {
	case "up":
		flags := flag.NewFlagSet("up", flag.ContinueOnError)
		path := flags.String("c", "veilnet.yaml", "client configuration")
		plain := flags.Bool("insecure-plain", false, "enable the unencrypted week-one lab tunnel")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		if !*plain {
			return errors.New("week-one lab requires explicit --insecure-plain")
		}
		return client.RunPlain(ctx, *path)
	case "genkey":
		pair, err := veilnetcrypto.GenerateKeyPair()
		if err != nil {
			return fmt.Errorf("genkey: %w", err)
		}
		_, err = fmt.Fprintln(os.Stdout, veilnetcrypto.EncodeKey(pair.Private))
		return err
	case "pubkey":
		input, err := io.ReadAll(os.Stdin)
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
		_, err = fmt.Fprintln(os.Stdout, veilnetcrypto.EncodeKey(public))
		return err
	default:
		return errors.New("usage: veilnet up -c veilnet.yaml --insecure-plain | genkey | pubkey")
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
