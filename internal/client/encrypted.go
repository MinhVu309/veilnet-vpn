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

// ErrDisconnected báo server yêu cầu kết thúc phiên hiện tại.
var ErrDisconnected = errors.New("server đã ngắt phiên VeilNet")

const maxEncryptedMTU = 1500

type session struct {
	localIndex, peerIndex uint32
	cipher                veilcrypto.Cipher
	config                protocol.TunnelConfig
}

// RunEncrypted bắt tay trước khi tạo TUN theo cấu hình server cấp.
func RunEncrypted(ctx context.Context, path string) error {
	return runEncrypted(ctx, path, nil)
}

func runEncrypted(ctx context.Context, path string, announce func(netip.Prefix, int)) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	pair, serverKey, err := secureKeys(path, cfg)
	if err != nil {
		return err
	}
	defer clear(pair.Private[:])
	return recoverSession(ctx, 2*time.Second, func() error {
		var dialer net.Dialer
		conn, err := dialer.DialContext(ctx, "udp4", cfg.Server.Endpoint)
		if err != nil {
			return fmt.Errorf("kết nối UDP: %w", err)
		}
		return runEncryptedSession(ctx, conn, cfg, veilcrypto.NewInitiator(pair, serverKey), tun.OpenIPv4, 5*time.Second, 10, announce)
	})
}

// runEncryptedConn sở hữu conn và mở TUN sau khi xác thực và xác nhận phiên.
// TODO(VH-07): bắt tay lại khi server khởi động lại giữa phiên.
func runEncryptedConn(ctx context.Context, conn net.Conn, name string, initiator *veilcrypto.Initiator,
	openTUN func(string, int, netip.Prefix) (tun.Device, error), interval time.Duration, attempts int,
) error {
	var cfg clientConfig
	cfg.Interface.Name = name
	return runEncryptedSession(ctx, conn, cfg, initiator, openTUN, interval, attempts, nil)
}

func runEncryptedSession(ctx context.Context, conn net.Conn, cfg clientConfig, initiator *veilcrypto.Initiator,
	openTUN func(string, int, netip.Prefix) (tun.Device, error), interval time.Duration, attempts int, announce func(netip.Prefix, int),
) error {
	defer func() { _ = conn.Close() }()
	s, err := handshake(ctx, conn, initiator, interval, attempts)
	if err != nil {
		return err
	}

	var plan networkPlan
	// Manage giữ khóa hệ thống trước khi áp dụng route và DNS.
	if announce != nil {
		remote, ok := conn.RemoteAddr().(*net.UDPAddr)
		if !ok {
			return errors.New("không đọc được endpoint UDP")
		}
		plan, err = planNetwork(ctx, systemCommand, cfg.Routing.Mode, cfg.Routing.SplitRoutes, s.config, remote.AddrPort().Addr().Unmap())
		if err != nil {
			return fmt.Errorf("lập kế hoạch route: %w", err)
		}
	}
	prefix := netip.PrefixFrom(s.config.VirtualIP, int(s.config.PrefixLen))
	dev, err := openTUN(cfg.Interface.Name, int(s.config.MTU), prefix)
	if err != nil {
		return fmt.Errorf("mở TUN cho phiên mã hóa: %w", err)
	}

	var restore func() error
	if announce != nil {
		restore, err = plan.apply(ctx, systemCommand, dev.Name())
		if err != nil {
			return errors.Join(fmt.Errorf("thiết lập mạng VPN: %w", err), dev.Close())
		}
		announce(prefix, dev.MTU())
	}
	now := time.Now()
	output := &rotatingSession{current: s, created: now, lastSent: now}
	var restoreErr error
	cleanup := func() error {
		if errors.Is(ctx.Err(), context.Canceled) {
			output.disconnect(conn)
		}
		if restore != nil {
			restoreErr = restore()
			return restoreErr
		}
		return nil
	}
	result := runPumps(ctx, dev, conn, cleanup,
		func() error { return output.send(conn, dev, dev.MTU()) },
		func() error {
			return output.receive(conn, dev, dev.MTU(), initiator, interval, attempts)
		})
	var network *net.OpError
	if restoreErr == nil && ctx.Err() == nil && (errors.Is(result, errSourceLost) || errors.Is(result, ErrConfigChanged) || errors.Is(result, veilcrypto.ErrKeyExpired) || errors.As(result, &network)) {
		return sessionLost{result}
	}
	return result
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
		if err := writePacket(conn, init.AppendTo(nil)); err != nil && !isTemporaryUDPError(err) {
			return session{}, fmt.Errorf("gửi HANDSHAKE_INIT: %w", err)
		}
		for ctx.Err() == nil {
			n, err := conn.Read(buf)
			if err != nil {
				if isTemporaryUDPError(err) {
					// ICMP port-unreachable không kết thúc lần chờ RESP hiện tại.
					continue
				}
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
			if cfg.MTU > maxEncryptedMTU {
				keys.Zero()
				return session{}, fmt.Errorf("MTU %d do server cấp vượt giới hạn %d", cfg.MTU, maxEncryptedMTU)
			}
			cipher, err := veilcrypto.NewCipher(keys)
			keys.Zero()
			if err != nil {
				return session{}, fmt.Errorf("tạo bộ mã hóa phiên: %w", err)
			}
			s := session{index, resp.SenderIndex, cipher, cfg}
			// DATA đầu tiên xác nhận khóa và cho server chuyển next thành current.
			if err := s.writeData(conn, nil, nil, nil); err != nil {
				if isTemporaryUDPError(err) {
					continue
				}
				return session{}, fmt.Errorf("xác nhận phiên: %w", err)
			}
			if err := conn.SetDeadline(time.Time{}); err != nil {
				return session{}, fmt.Errorf("xóa hạn bắt tay: %w", err)
			}
			return s, nil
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
		if err := s.writeData(dst, packet[:n], ciphertext, frame); err != nil && !isTemporaryUDPError(err) {
			return err
		}
	}
}

// writeData mã hóa một gói IP hoặc thông điệp điều khiển qua cùng bộ đếm phiên.
func (s session) writeData(dst io.Writer, packet, ciphertext, frame []byte) error {
	counter, sealed, err := s.cipher.Seal(ciphertext[:0], packet)
	if err != nil {
		return fmt.Errorf("mã hóa DATA: %w", err)
	}
	msg := protocol.Data{ReceiverIndex: s.peerIndex, Counter: counter, Ciphertext: sealed}
	if err := writePacket(dst, msg.AppendTo(frame[:0])); err != nil {
		return fmt.Errorf("gửi DATA: %w", err)
	}
	return nil
}

func (s session) receive(dst io.Writer, src io.Reader, mtu int) error {
	frame := make([]byte, mtu+protocol.MaxDataOverhead+1)
	packet := make([]byte, 0, mtu)
	for {
		n, err := src.Read(frame)
		if isTemporaryUDPError(err) {
			continue
		}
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
		if len(opened) >= 2 && opened[0] == 0 && opened[1] == 1 {
			return ErrDisconnected
		}
		if opened[0]>>4 != 4 || len(opened) < 20 {
			continue
		}
		if err := writePacket(dst, opened); err != nil {
			return fmt.Errorf("ghi DATA vào TUN: %w", err)
		}
	}
}
