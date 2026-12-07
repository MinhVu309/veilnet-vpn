package client

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestPlainRoundTrip(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	device, host := net.Pipe()
	defer host.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- bridge(ctx, device, conn, 1400) }()
	deadline := time.Now().Add(3 * time.Second)
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := host.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	packet := []byte{0x45, 0, 0, 20}
	if _, err := host.Write(packet); err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	n, peer, err := server.ReadFromUDP(buf[:])
	if err != nil || !bytes.Equal(buf[:n], packet) {
		t.Fatalf("outbound packet mismatch: %v", err)
	}
	if _, err := server.WriteToUDP(packet, peer); err != nil {
		t.Fatal(err)
	}
	n, err = host.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], packet) {
		t.Fatalf("inbound packet mismatch: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client did not stop")
	}
}
