package client

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

func TestSendAuthenticatedDisconnect(t *testing.T) {
	send, recv := [32]byte{17}, [32]byte{29}
	cipher, err := veilcrypto.NewCipher(veilcrypto.SessionKeys{Send: send, Recv: recv})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := veilcrypto.NewCipher(veilcrypto.SessionKeys{Send: recv, Recv: send})
	if err != nil {
		t.Fatal(err)
	}
	conn, server := net.Pipe()
	defer func() { _ = conn.Close(); _ = server.Close() }()
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	const index = 52
	out := &sessionOutput{conn: conn}
	done := make(chan struct{})
	go func() {
		defer close(done)
		out.disconnect(session{peerIndex: index, cipher: cipher})
	}()
	buf := make([]byte, 128)
	n, err := server.Read(buf)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	message, err := protocol.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	data, ok := message.(*protocol.Data)
	if !ok || data.ReceiverIndex != index {
		t.Fatalf("cần gói DATA với receiver_idx = %d", index)
	}
	plain, err := peer.Open(nil, data.Counter, data.Ciphertext)
	if err != nil || !bytes.Equal(plain, []byte{0x00, 0x01}) {
		t.Fatalf("gói DISCONNECT không hợp lệ: %v", err)
	}
	if _, err := out.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("vẫn cho phép DATA sau DISCONNECT: %v", err)
	}
}
