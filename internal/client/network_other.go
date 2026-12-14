//go:build !linux && !windows

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

type networkPlan struct{}

var systemCommand = struct{}{}

func planNetwork(_ context.Context, _ struct{}, _ string, _ []netip.Prefix, _ protocol.TunnelConfig, _ netip.Addr) (networkPlan, error) {
	return networkPlan{}, fmt.Errorf("cấu hình route và DNS trên nền tảng này: %w", errors.ErrUnsupported)
}
func (networkPlan) apply(_ context.Context, _ struct{}, _ string) (func() error, error) {
	return nil, errors.ErrUnsupported
}
