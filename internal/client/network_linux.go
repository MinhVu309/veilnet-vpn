//go:build linux

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

type systemRoute struct {
	Device  string `json:"dev"`
	Gateway string `json:"gateway"`
}

type commandRunner func(context.Context, string, ...string) ([]byte, error)

func systemCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- các lệnh Linux được gọi với từng đối số, không qua shell.
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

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
		out, err := run(ctx, "ip", "-4", "-j", "route", "get", endpoint.String())
		if err != nil {
			return plan, err
		}
		var current []systemRoute
		if err := json.Unmarshal(out, &current); err != nil {
			return plan, fmt.Errorf("đọc route tới server: %w", err)
		}
		if len(current) != 1 || current[0].Device == "" {
			return plan, errors.New("không tìm được đường cũ tới server")
		}
		plan.routes = append(plan.routes, routeSpec{netip.PrefixFrom(endpoint, 32), current[0]})
	}
	for _, prefix := range split {
		plan.routes = append(plan.routes, routeSpec{prefix.Masked(), systemRoute{}})
	}
	return plan, nil
}

func (p networkPlan) apply(ctx context.Context, run commandRunner, device string) (func() error, error) {
	var undo []func() error
	cleanup := func() error {
		var err error
		for i := len(undo) - 1; i >= 0; i-- {
			err = errors.Join(err, undo[i]())
		}
		return err
	}
	fail := func(err error) (func() error, error) { return nil, errors.Join(err, cleanup()) }
	for _, r := range p.routes {
		via := r.via
		if via.Device == "" {
			via.Device = device
		}
		prefix := r.prefix.String()
		out, err := run(ctx, "ip", "-4", "-j", "route", "show", "exact", prefix)
		if err != nil {
			return fail(err)
		}
		var routes []systemRoute
		if err := json.Unmarshal(out, &routes); err != nil {
			return fail(fmt.Errorf("đọc route %s: %w", prefix, err))
		}
		if len(routes) > 0 {
			if len(routes) == 1 && routes[0] == via {
				continue
			}
			return fail(fmt.Errorf("xung đột route %s", prefix))
		}
		args := []string{prefix}
		if via.Gateway != "" {
			args = append(args, "via", via.Gateway)
		}
		args = append(args, "dev", via.Device)
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if _, err := run(context.WithoutCancel(ctx), "ip", append([]string{"-4", "route", "add"}, args...)...); err != nil {
			return fail(err)
		}
		undo = append(undo, func() error {
			_, err := run(context.Background(), "ip", append([]string{"-4", "route", "del"}, args...)...)
			if err != nil {
				// Kernel có thể xóa route khi giao diện mất địa chỉ.
				out, checkErr := run(context.Background(), "ip", "-4", "-j", "route", "show", "exact", prefix)
				var remaining []systemRoute
				if checkErr == nil && json.Unmarshal(out, &remaining) == nil {
					for _, route := range remaining {
						if route == via {
							return err
						}
					}
					return nil
				}
			}
			return err
		})
	}
	if p.dns.IsValid() && !p.dns.IsUnspecified() {
		restore, err := setResolver(ctx, run, device, p.dns)
		if err != nil {
			return fail(err)
		}
		undo = append(undo, restore)
	}
	return cleanup, nil
}

func setResolver(ctx context.Context, run commandRunner, device string, dns netip.Addr) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := run(ctx, "resolvectl", "status", device); err == nil {
		revert := func() error {
			_, err := run(context.Background(), "resolvectl", "revert", device)
			return err
		}
		if _, err := run(ctx, "resolvectl", "dns", device, dns.String()); err != nil {
			return nil, errors.Join(err, revert())
		}
		if _, err := run(ctx, "resolvectl", "domain", device, "~."); err != nil {
			return nil, errors.Join(err, revert())
		}
		return revert, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return resolverForControl(controlDir).replace(dns)
}
