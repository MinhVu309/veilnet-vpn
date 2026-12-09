// Command veilnet runs the VeilNet client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/MinhVu309/veilnet-vpn/internal/client"
	"github.com/MinhVu309/veilnet-vpn/internal/config"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Println("veilnet", config.Version)
		return nil
	}
	if args[0] != "up" {
		return errors.New("usage: veilnet up -c veilnet.yaml --insecure-plain")
	}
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
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
