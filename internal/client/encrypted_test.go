package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

type packetReader func([]byte) (int, error)

func (f packetReader) Read(p []byte) (int, error) { return f(p) }

func TestEncryptedHandshake(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "phản hồi ngay"
		if lost {
			name = "mất INIT đầu"
		}
		t.Run(name, func(t *testing.T) {
			peer, err := veilcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			local, err := veilcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			initiator := veilcrypto.NewInitiator(local, peer.Public)
			responder := veilcrypto.NewResponder(peer, func(pub [32]byte) (string, bool, error) {
				return "lab", pub == local.Public, nil
			}, veilcrypto.NewMemoryTimestamps())
			conn, srv := net.Pipe()
			defer func() { _ = conn.Close() }()
			defer func() { _ = srv.Close() }()
			want := protocol.TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.9"), PrefixLen: 24, MTU: 1320}
			type answer struct {
				cipher veilcrypto.Cipher
				err    error
			}
			answers := make(chan answer, 1)
			go func() {
				cipher, err := respondOnPipe(srv, responder, want, lost)
				answers <- answer{cipher, err}
			}()
			s, err := handshake(t.Context(), conn, initiator, 200*time.Millisecond, 3)
			if err != nil {
				t.Fatal(err)
			}
			reply := <-answers
			if reply.err != nil || s.config != want || s.peerIndex != 7 || s.localIndex == 0 {
				t.Fatalf("phiên: %+v, %v", s.config, reply.err)
			}
			ip := make([]byte, 20)
			ip[0], ip[3] = 0x45, 20
			tries := 0
			var datagram bytes.Buffer
			if err := s.send(&datagram, packetReader(func(b []byte) (int, error) {
				tries++
				switch tries {
				case 1:
					return 0, io.ErrShortBuffer
				case 2:
					return copy(b, ip), nil
				default:
					return 0, io.EOF
				}
			}), 1320); !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			m, err := protocol.Decode(datagram.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			frame, ok := m.(*protocol.Data)
			if !ok {
				t.Fatalf("kiểu gói gửi: %T, cần DATA", m)
			}
			if bytes.Contains(frame.Ciphertext, ip) || frame.ReceiverIndex != s.peerIndex || frame.Counter != 1 {
				t.Fatal("sai DATA gửi")
			}
			decrypted, err := reply.cipher.Open(nil, frame.Counter, frame.Ciphertext)
			if err != nil || !bytes.Equal(ip, decrypted) {
				t.Fatalf("server không giải được DATA: %v", err)
			}
			c, sealed, err := reply.cipher.Seal(nil, ip)
			if err != nil {
				t.Fatal(err)
			}
			data := (&protocol.Data{ReceiverIndex: s.localIndex, Counter: c, Ciphertext: sealed}).AppendTo(nil)
			bad := bytes.Clone(data)
			bad[len(bad)-1] ^= 1
			kickCounter, kickPayload, err := reply.cipher.Seal(nil, []byte{0, 1, 8})
			if err != nil {
				t.Fatal(err)
			}
			kick := (&protocol.Data{ReceiverIndex: s.localIndex, Counter: kickCounter, Ciphertext: kickPayload}).AppendTo(nil)
			input := [][]byte{bad, data, data, kick}
			var received bytes.Buffer
			err = s.receive(&received, packetReader(func(b []byte) (int, error) {
				if len(input) == 0 {
					return 0, io.EOF
				}
				n := copy(b, input[0])
				input = input[1:]
				return n, nil
			}), 1320)
			if !errors.Is(err, ErrDisconnected) || !bytes.Equal(received.Bytes(), ip) {
				t.Fatal("sai xác thực hoặc chống phát lại chiều nhận")
			}
		})
	}
}

func respondOnPipe(conn net.Conn, r *veilcrypto.Responder, cfg protocol.TunnelConfig, drop bool) (veilcrypto.Cipher, error) {
	buf := make([]byte, 256)
	if drop {
		if _, err := conn.Read(buf); err != nil {
			return nil, err
		}
	}
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	msg, err := protocol.Decode(buf[:n])
	if err != nil {
		return nil, err
	}
	init, ok := msg.(*protocol.HandshakeInit)
	if !ok {
		return nil, fmt.Errorf("kiểu gói bắt tay: %T, cần INIT", msg)
	}
	pending, err := r.ConsumeInit(init)
	if err != nil {
		return nil, err
	}
	resp, keys, err := r.CreateResponse(pending, 7, cfg)
	if err != nil {
		return nil, err
	}
	defer keys.Zero()
	if err := writePacket(conn, resp.AppendTo(nil)); err != nil {
		return nil, err
	}
	cipher, err := veilcrypto.NewCipher(keys)
	if err != nil {
		return nil, err
	}
	n, err = conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return cipher, checkConfirmation(cipher, resp.SenderIndex, buf[:n])
}

func checkConfirmation(cipher veilcrypto.Cipher, peerIndex uint32, packet []byte) error {
	msg, err := protocol.Decode(packet)
	if err != nil {
		return err
	}
	data, ok := msg.(*protocol.Data)
	if !ok || data.ReceiverIndex != peerIndex || data.Counter != 0 {
		return fmt.Errorf("gói đầu tiên là %T, cần DATA với receiver_idx %d, counter 0", msg, peerIndex)
	}
	plain, err := cipher.Open(nil, data.Counter, data.Ciphertext)
	if err != nil {
		return err
	}
	if len(plain) != 0 {
		return errors.New("DATA xác nhận phải rỗng")
	}
	return nil
}
