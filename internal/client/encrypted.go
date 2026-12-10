package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/tun"
)

type session struct {
	localIndex, peerIndex uint32
	cipher                veilcrypto.Cipher
	config                protocol.TunnelConfig
}

// RunEncrypted bắt tay trước khi tạo TUN theo cấu hình server cấp.
func RunEncrypted(ctx context.Context, path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	pair, serverKey, err := secureKeys(path, cfg)
	if err != nil {
		return err
	}
	defer clear(pair.Private[:])
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp4", cfg.Server.Endpoint)
	if err != nil {
		return fmt.Errorf("kết nối UDP: %w", err)
	}
	defer func() { _ = conn.Close() }()
	s, err := handshake(ctx, conn, veilcrypto.NewInitiator(pair, serverKey), 5*time.Second, 10)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(s.config.VirtualIP, int(s.config.PrefixLen))
	dev, err := tun.OpenIPv4(cfg.Interface.Name, int(s.config.MTU), prefix)
	if err != nil {
		return fmt.Errorf("mở TUN cho phiên mã hóa: %w", err)
	}
	return runPumps(ctx, dev, conn,
		func() error { return s.send(conn, dev, dev.MTU()) },
		func() error { return s.receive(dev, conn, dev.MTU()) })
}

func handshake(ctx context.Context, conn net.Conn, initiator *veilcrypto.Initiator, interval time.Duration, attempts int) (session, error) {
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(canceled)
	})
	defer func() {
		if !stop() {
			<-canceled
		}
	}()
	buf := make([]byte, 256)
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return session{}, err
		}
		var random [4]byte
		if _, err := rand.Read(random[:]); err != nil {
			return session{}, fmt.Errorf("tạo chỉ số phiên: %w", err)
		}
		index := max(1, binary.LittleEndian.Uint32(random[:]))
		init, err := initiator.CreateInit(index, time.Now())
		if err != nil {
			return session{}, fmt.Errorf("tạo HANDSHAKE_INIT: %w", err)
		}
		if err := conn.SetDeadline(time.Now().Add(interval)); err != nil {
			return session{}, fmt.Errorf("đặt hạn bắt tay: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return session{}, err
		}
		if err := writePacket(conn, init.AppendTo(nil)); err != nil {
			return session{}, fmt.Errorf("gửi HANDSHAKE_INIT: %w", err)
		}
		for ctx.Err() == nil {
			n, err := conn.Read(buf)
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					return session{}, fmt.Errorf("đọc HANDSHAKE_RESP: %w", err)
				}
				break
			}
			msg, err := protocol.Decode(buf[:n])
			resp, ok := msg.(*protocol.HandshakeResponse)
			if err != nil || !ok || resp.SenderIndex == 0 {
				continue
			}
			keys, cfg, err := initiator.ConsumeResponse(resp)
			if err != nil {
				continue
			}
			cipher, err := veilcrypto.NewCipher(keys)
			keys.Zero()
			if err != nil {
				return session{}, fmt.Errorf("tạo bộ mã hóa phiên: %w", err)
			}
			if err := conn.SetDeadline(time.Time{}); err != nil {
				return session{}, fmt.Errorf("xóa hạn bắt tay: %w", err)
			}
			return session{index, resp.SenderIndex, cipher, cfg}, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return session{}, err
	}
	return session{}, fmt.Errorf("server chưa trả lời xác thực sau %d lần bắt tay: %w", attempts, os.ErrDeadlineExceeded)
}

func (s session) send(dst io.Writer, src io.Reader, mtu int) error {
	packet := make([]byte, mtu)
	ciphertext := make([]byte, 0, mtu+protocol.TagLen)
	frame := make([]byte, 0, mtu+protocol.MaxDataOverhead)
	for {
		n, err := src.Read(packet)
		if errors.Is(err, io.ErrShortBuffer) {
			continue // TUN đã bỏ gói quá MTU.
		}
		if err != nil {
			return fmt.Errorf("đọc TUN: %w", err)
		}
		counter, sealed, err := s.cipher.Seal(ciphertext[:0], packet[:n])
		if err != nil {
			return fmt.Errorf("mã hóa DATA: %w", err)
		}
		msg := protocol.Data{ReceiverIndex: s.peerIndex, Counter: counter, Ciphertext: sealed}
		if err := writePacket(dst, msg.AppendTo(frame[:0])); err != nil {
			return fmt.Errorf("gửi DATA: %w", err)
		}
	}
}

func (s session) receive(dst io.Writer, src io.Reader, mtu int) error {
	frame := make([]byte, mtu+protocol.MaxDataOverhead+1)
	packet := make([]byte, 0, mtu)
	for {
		n, err := src.Read(frame)
		if err != nil {
			return fmt.Errorf("nhận DATA: %w", err)
		}
		if n == len(frame) {
			continue
		}
		msg, err := protocol.Decode(frame[:n])
		data, ok := msg.(*protocol.Data)
		if err != nil || !ok || data.ReceiverIndex != s.localIndex {
			continue
		}
		opened, err := s.cipher.Open(packet[:0], data.Counter, data.Ciphertext)
		if err != nil || len(opened) == 0 {
			continue
		}
		if len(opened) == 2 && opened[0] == 0 && opened[1] == 1 {
			return errors.New("server đã ngắt phiên VeilNet")
		}
		if opened[0]>>4 != 4 || len(opened) < 20 {
			continue
		}
		if err := writePacket(dst, opened); err != nil {
			return fmt.Errorf("ghi DATA vào TUN: %w", err)
		}
	}
}
