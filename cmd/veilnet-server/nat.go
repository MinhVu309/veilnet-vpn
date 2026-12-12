package main

import (
	"fmt"
	"log/slog"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/netcfg"
)

// natSetup là netcfg.Setup; đổi được trong test để không cần root và nft.
var natSetup = netcfg.Setup

// setupNAT bật ip_forward, NAT và MSS clamp bằng netcfg khi nat.enabled=true.
// Phải gọi sau khi TUN đã mở để rule khớp interface thật. Trả hàm dọn (luôn
// khác nil, gọi nhiều lần được); khi tắt NAT thì hàm dọn không làm gì.
func setupNAT(cfg *config.Server, log *slog.Logger) (func() error, error) {
	if !cfg.NAT.Enabled {
		return func() error { return nil }, nil
	}
	td, err := natSetup(netcfg.Config{
		TUNName:      cfg.TUN.Name,
		VPNSubnet:    cfg.Network,
		WANInterface: cfg.NAT.WANInterface,
		StateDir:     cfg.NAT.StateDir,
	})
	if err != nil {
		return nil, fmt.Errorf("bật NAT: %w", err)
	}
	wan := cfg.NAT.WANInterface
	if wan == "" {
		wan = "tự dò"
	}
	log.Info("đã bật NAT", "tun", cfg.TUN.Name, "subnet", cfg.Network, "wan", wan)
	return func() error {
		if err := td(); err != nil {
			return fmt.Errorf("dọn NAT: %w", err)
		}
		log.Info("đã dọn NAT")
		return nil
	}, nil
}
