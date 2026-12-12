package main

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/netcfg"
)

func natTestConfig(t *testing.T, natYAML string) *config.Server {
	t.Helper()
	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\ntun: {name: vn-test}\nnetwork: 10.9.0.0/24\n"+natYAML), nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// fakeNATSetup thay natSetup, ghi lại các lần gọi và số lần dọn.
func fakeNATSetup(t *testing.T, setupErr, teardownErr error) (calls *[]netcfg.Config, teardowns *int) {
	t.Helper()
	old := natSetup
	t.Cleanup(func() { natSetup = old })
	calls, teardowns = new([]netcfg.Config), new(int)
	natSetup = func(c netcfg.Config) (netcfg.Teardown, error) {
		*calls = append(*calls, c)
		if setupErr != nil {
			return nil, setupErr
		}
		return func() error { *teardowns++; return teardownErr }, nil
	}
	return calls, teardowns
}

func TestSetupNATDisabled(t *testing.T) {
	calls, teardowns := fakeNATSetup(t, nil, nil)
	td, err := setupNAT(natTestConfig(t, ""), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || td == nil {
		t.Fatalf("td=%v err=%v", td == nil, err)
	}
	if err := td(); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 || *teardowns != 0 {
		t.Fatalf("NAT tắt mà vẫn gọi netcfg: calls=%d teardowns=%d", len(*calls), *teardowns)
	}
}

func TestSetupNATEnabled(t *testing.T) {
	tests := []struct {
		name, yaml string
		want       netcfg.Config
	}{
		{"tự dò WAN", "nat: {enabled: true}\n", netcfg.Config{
			TUNName: "vn-test", VPNSubnet: netip.MustParsePrefix("10.9.0.0/24"), StateDir: config.DefaultNATStateDir}},
		{"WAN và stateDir chỉ định", "nat: {enabled: true, wanInterface: eth1, stateDir: /tmp/vn}\n", netcfg.Config{
			TUNName: "vn-test", VPNSubnet: netip.MustParsePrefix("10.9.0.0/24"), WANInterface: "eth1", StateDir: "/tmp/vn"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls, teardowns := fakeNATSetup(t, nil, nil)
			var logs strings.Builder
			log := slog.New(slog.NewTextHandler(&logs, nil))
			td, err := setupNAT(natTestConfig(t, tc.yaml), log)
			if err != nil {
				t.Fatal(err)
			}
			if len(*calls) != 1 || (*calls)[0] != tc.want {
				t.Fatalf("netcfg.Setup nhận %+v, muốn %+v", *calls, tc.want)
			}
			if *teardowns != 0 {
				t.Fatal("Teardown bị gọi quá sớm")
			}
			if err := td(); err != nil || *teardowns != 1 {
				t.Fatalf("dọn: err=%v teardowns=%d", err, *teardowns)
			}
			if !strings.Contains(logs.String(), "đã bật NAT") || !strings.Contains(logs.String(), "đã dọn NAT") {
				t.Fatalf("thiếu log: %s", logs.String())
			}
			if tc.want.WANInterface == "" && !strings.Contains(logs.String(), "tự dò") {
				t.Fatalf("log phải ghi WAN tự dò: %s", logs.String())
			}
		})
	}
}

func TestSetupNATErrors(t *testing.T) {
	boom := errors.New("nft hỏng")
	t.Run("Setup lỗi", func(t *testing.T) {
		fakeNATSetup(t, boom, nil)
		td, err := setupNAT(natTestConfig(t, "nat: {enabled: true}\n"), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if !errors.Is(err, boom) || td != nil {
			t.Fatalf("td=%v err=%v", td == nil, err)
		}
	})
	t.Run("Teardown lỗi", func(t *testing.T) {
		fakeNATSetup(t, nil, boom)
		td, err := setupNAT(natTestConfig(t, "nat: {enabled: true}\n"), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if err := td(); !errors.Is(err, boom) {
			t.Fatalf("err = %v", err)
		}
	})
}
