package client

import (
	"bytes"
	"context"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"net"
	"testing"
	"time"
)

func TestPlainRoundTrip(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	device, host := net.Pipe()
	defer func() { _ = host.Close() }()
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
	var buf [128]byte
	n, peer, err := server.ReadFromUDP(buf[:])
	expected := (&protocol.Data{Ciphertext: append(append([]byte{}, packet...), make([]byte, protocol.TagLen)...)}).AppendTo(nil)
	if err != nil || !bytes.Equal(buf[:n], expected) {
		t.Fatalf("outbound packet mismatch: %v", err)
	}
	badTag := bytes.Clone(expected)
	badTag[len(badTag)-1] = 1
	badTag[protocol.DataHeaderLen] = 0xff
	if _, err := server.WriteToUDP(badTag, peer); err != nil {
		t.Fatal(err)
	}
	wrongIndex := (&protocol.Data{ReceiverIndex: 1, Ciphertext: append([]byte{0xff}, make([]byte, protocol.TagLen)...)}).AppendTo(nil)
	if _, err := server.WriteToUDP(wrongIndex, peer); err != nil {
		t.Fatal(err)
	}
	if _, err := server.WriteToUDP(expected, peer); err != nil {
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
