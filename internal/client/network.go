//go:build linux || windows

package client

import (
	"context"
	"errors"
	"net/netip"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

type routeSpec struct {
	prefix netip.Prefix
	via    systemRoute
}

type networkPlan struct {
	routes []routeSpec
	dns    netip.Addr
}

func planNetwork(ctx context.Context, run commandRunner, mode string, split []netip.Prefix, cfg protocol.TunnelConfig, endpoint netip.Addr) (networkPlan, error) {
	var plan networkPlan
	switch mode {
	case "":
		if cfg.FullTunnel {
			mode = "full"
		} else {
			mode = "split"
		}
	case "full", "split":
	default:
		return plan, errors.New("routing.mode phải là full hoặc split")
	}
	if mode == "full" {
		if !cfg.FullTunnel {
			return plan, errors.New("server không cấp quyền full-tunnel")
		}
		split = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
		plan.dns = cfg.DNS
	}
	// Ghi nhận đường tới UDP trước khi TUN tạo tuyến mạng ảo.
	connected := netip.PrefixFrom(cfg.VirtualIP, int(cfg.PrefixLen)).Masked()
	pin := connected.Contains(endpoint)
	for _, prefix := range split {
		if !prefix.Addr().Is4() {
			return plan, errors.New("routing.splitRoutes hiện chỉ hỗ trợ prefix IPv4")
		}
		pin = pin || prefix.Contains(endpoint)
	}
	if pin {
		via, err := endpointRoute(ctx, run, endpoint)
		if err != nil {
			return plan, err
		}
		plan.routes = append(plan.routes, routeSpec{netip.PrefixFrom(endpoint, 32), via})
	}
	for _, prefix := range split {
		plan.routes = append(plan.routes, routeSpec{prefix.Masked(), systemRoute{}})
	}
	return plan, nil
}
