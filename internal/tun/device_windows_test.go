package tun

import (
	"errors"
	"io"
	"testing"

	wireguard "golang.zx2c4.com/wireguard/tun"
)

type mockWintun struct{ wireguard.Device }

func (mockWintun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = copy(bufs[0][offset:], "abcd")
	return 1, nil
}
func (mockWintun) Write(_ [][]byte, _ int) (int, error) { return 1, nil }

func TestWindowsPackets(t *testing.T) {
	d := &windowsDevice{native: mockWintun{}, mtu: 1300}
	b := make([]byte, 4)
	if n, err := d.Read(b[:3]); n != 0 || !errors.Is(err, io.ErrShortBuffer) || b[0] != 0 {
		t.Fatalf("gói bị cắt: %d %v", n, err)
	}
	if n, err := d.Read(b); n != 4 || err != nil || string(b) != "abcd" {
		t.Fatalf("đọc: %d %v", n, err)
	}
	if n, err := d.Write(b); n != 4 || err != nil {
		t.Fatalf("ghi: %d %v", n, err)
	}
	if _, err := d.Write(make([]byte, 1301)); err == nil {
		t.Fatal("vượt MTU")
	}
}
