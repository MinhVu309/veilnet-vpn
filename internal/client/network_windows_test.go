package client

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"golang.org/x/sys/windows"
)

func TestSelectWindowsRoute(t *testing.T) {
	endpoint := netip.MustParseAddr("203.0.113.10")
	rows := make([]windows.MibIpForwardRow2, 4)
	for i := range rows {
		rows[i].InterfaceIndex = 7
		rows[i].NextHop.Data[0] = 0x0101a8c0 // 192.168.1.1
	}
	rows[1].DestinationPrefix.PrefixLength = 24
	rows[1].DestinationPrefix.Prefix.Data[0] = 0x007100cb
	rows[1].Metric = 20
	rows[2] = rows[1]
	rows[2].Metric = 5
	rows[2].NextHop.Data[0] = 0x0201a8c0
	rows[3].InterfaceIndex = 8
	rows[3].DestinationPrefix.PrefixLength = 32
	rows[3].DestinationPrefix.Prefix.Data[0] = 0x0a7100cb
	via, err := selectRoute(rows, 7, endpoint)
	if err != nil || via.Gateway != "192.168.1.2" || via.Device != "7" || via.existing {
		t.Fatalf("route %v: %v", via, err)
	}
	rows[3].InterfaceIndex = 7
	via, err = selectRoute(rows, 7, endpoint)
	if err != nil || !via.existing {
		t.Fatalf("route /32 %v: %v", via, err)
	}
}

func TestWindowsRouteRollback(t *testing.T) {
	p := networkPlan{routes: []routeSpec{
		{prefix: netip.MustParsePrefix("203.0.113.10/32"), via: systemRoute{Device: "7", Gateway: "192.168.1.1"}},
		{prefix: netip.MustParsePrefix("0.0.0.0/1")},
		{prefix: netip.MustParsePrefix("128.0.0.0/1")},
	}, dns: netip.MustParseAddr("10.8.0.1")}
	want := []string{
		"add route prefix=203.0.113.10/32 interface=7 nexthop=192.168.1.1 store=active",
		"add route prefix=0.0.0.0/1 interface=15 store=active",
		"add route prefix=128.0.0.0/1 interface=15 store=active",
		"set dnsservers name=15 source=static address=10.8.0.1 validate=no",
		"set dnsservers name=15 source=dhcp",
		"delete route prefix=128.0.0.0/1 interface=15 store=active",
		"delete route prefix=0.0.0.0/1 interface=15 store=active",
		"delete route prefix=203.0.113.10/32 interface=7 nexthop=192.168.1.1 store=active",
	}
	for _, tc := range []struct {
		name     string
		fail     int
		commands []string
	}{
		{"Ctrl+C", 0, want}, {"route", 3, slices.Concat(want[:3], want[6:])}, {"DNS", 4, want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			failure := errors.New("netsh error")
			run := func(c context.Context, args ...string) error {
				if err := c.Err(); err != nil {
					t.Fatal(err)
				}
				calls = append(calls, strings.Join(args, " "))
				if len(calls) == tc.fail {
					return failure
				}
				return nil
			}
			cleanup, err := p.applyRoutes(ctx, run, "15")
			if tc.fail == 0 {
				if err != nil {
					t.Fatal(err)
				}
				cancel()
				if err := cleanup(); err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, failure) || cleanup != nil {
				t.Fatalf("lỗi netsh: %v", err)
			}
			if !slices.Equal(calls, tc.commands) {
				t.Fatalf("netsh: %v", calls)
			}
		})
	}
}

func TestWindowsSplitAndExistingPin(t *testing.T) {
	cfg := protocol.TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.2"), PrefixLen: 24, DNS: netip.MustParseAddr("10.8.0.1")}
	endpoint := netip.MustParseAddr("203.0.113.10")
	if _, err := planNetwork(t.Context(), nil, "full", nil, cfg, endpoint); err == nil {
		t.Fatal("server không cấp full tunnel")
	}
	p, err := planNetwork(t.Context(), nil, "split", []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}, cfg, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	p.routes = append(p.routes, routeSpec{prefix: netip.PrefixFrom(endpoint, 32), via: systemRoute{Device: "7", existing: true}})
	var calls []string
	cleanup, err := p.applyRoutes(t.Context(), func(_ context.Context, args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}, "15")
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"add route prefix=10.9.0.0/16 interface=15 store=active", "delete route prefix=10.9.0.0/16 interface=15 store=active"}) {
		t.Fatalf("split: %v", calls)
	}
}
