package client

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// ErrConfigChanged báo rằng client cần kết nối lại để áp dụng cấu hình mạng mới.
var ErrConfigChanged = errors.New("cấu hình mạng thay đổi khi rekey; cần kết nối lại")

// rotatingSession dùng một bộ đọc UDP chung cho RESP và DATA.
// Đồng bộ thao tác ghi và đổi khóa để gửi xác nhận trước DATA mới.
type rotatingSession struct {
	mu                                 sync.Mutex
	current, previous                  session
	created, previousCreated, lastSent time.Time
	stopped                            bool
}

func (r *rotatingSession) send(conn net.Conn, src io.Reader, mtu int) error {
	packet := make([]byte, mtu)
	sealed := make([]byte, 0, mtu+protocol.TagLen)
	frame := make([]byte, 0, mtu+protocol.MaxDataOverhead)
	for {
		n, err := src.Read(packet)
		if errors.Is(err, io.ErrShortBuffer) {
			continue
		}
		if err != nil {
			return fmt.Errorf("đọc TUN: %w", err)
		}
		r.mu.Lock()
		err = r.write(conn, packet[:n], sealed, frame, time.Now())
		r.mu.Unlock()
		if err != nil && !isTemporaryUDPError(err) {
			return err
		}
	}
}

func (r *rotatingSession) write(conn net.Conn, packet, sealed, frame []byte, now time.Time) error {
	if r.stopped {
		return net.ErrClosed
	}
	if veilcrypto.KeyExpired(r.created, now) {
		return veilcrypto.ErrKeyExpired
	}
	if err := r.current.writeData(conn, packet, sealed, frame); err != nil {
		return err
	}
	r.lastSent = now
	return nil
}

func (r *rotatingSession) disconnect(conn net.Conn) {
	// Giới hạn thời gian ghi khi giữ khóa và khi gửi gói điều khiển cuối.
	if conn.SetWriteDeadline(time.Now().Add(250*time.Millisecond)) != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if conn.SetWriteDeadline(time.Now().Add(250*time.Millisecond)) == nil {
		_ = r.write(conn, []byte{0, 1}, nil, nil, time.Now())
	}
	r.stopped = true
}

func (r *rotatingSession) receive(conn net.Conn, dst io.Writer, mtu int, initiator *veilcrypto.Initiator, retry time.Duration, attempts int) error {
	frame := make([]byte, mtu+protocol.MaxDataOverhead+1)
	packet := make([]byte, 0, mtu)
	var pending uint32
	var nextTry time.Time
	tried := 0
	var checkSource time.Time
	for {
		now := time.Now()
		if !now.Before(checkSource) {
			if !sourceAvailable(conn.LocalAddr()) {
				return errSourceLost
			}
			checkSource = now.Add(time.Second)
		}
		r.mu.Lock()
		if r.previous.cipher != nil && veilcrypto.KeyExpired(r.previousCreated, now) {
			r.previous = session{}
			r.previousCreated = time.Time{}
		}
		created, lastSent, active, previous := r.created, r.lastSent, r.current, r.previous
		r.mu.Unlock()
		expires := created.Add(veilcrypto.RejectAfterTime)
		if !now.Before(expires) {
			return veilcrypto.ErrKeyExpired
		}
		keepalive := time.Duration(active.config.KeepaliveSeconds) * time.Second
		due := created.Add(veilcrypto.RekeyAfterTime)
		sent, _ := veilcrypto.SentCount(active.cipher)
		if (pending != 0 || veilcrypto.RekeyDue(created, sent, now)) && !now.Before(nextTry) && tried < attempts {
			var random [4]byte
			if _, err := rand.Read(random[:]); err != nil {
				return fmt.Errorf("tạo chỉ số rekey: %w", err)
			}
			pending = binary.LittleEndian.Uint32(random[:])
			for pending == 0 || pending == active.localIndex || pending == previous.localIndex {
				pending++
			}
			init, err := initiator.CreateInit(pending, now)
			if err != nil {
				return fmt.Errorf("tạo INIT rekey: %w", err)
			}
			if err := writePacket(conn, init.AppendTo(nil)); err != nil && !isTemporaryUDPError(err) {
				return fmt.Errorf("gửi INIT rekey: %w", err)
			}
			tried++
			nextTry = now.Add(retry)
		}
		if keepalive > 0 && !now.Before(lastSent.Add(keepalive)) {
			r.mu.Lock()
			err := r.write(conn, nil, nil, nil, now)
			// Lùi lần gửi tiếp theo khi có lỗi ICMP đang chờ.
			r.lastSent = now
			r.mu.Unlock()
			if err != nil && !isTemporaryUDPError(err) {
				return err
			}
			lastSent = now
		}
		// Kiểm tra số gói đã gửi kể cả khi tunnel chỉ truyền một chiều.
		deadline := now.Add(time.Second)
		if expires.Before(deadline) {
			deadline = expires
		}
		if tried < attempts {
			if pending != 0 {
				due = nextTry
			}
			if due.After(now) && due.Before(deadline) {
				deadline = due
			}
		}
		if keepalive > 0 && lastSent.Add(keepalive).Before(deadline) {
			deadline = lastSent.Add(keepalive)
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return fmt.Errorf("đặt hạn DATA: %w", err)
		}
		n, err := conn.Read(frame)
		if isTemporaryUDPError(err) || errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return fmt.Errorf("nhận UDP: %w", err)
		}
		if n == len(frame) {
			continue
		}
		msg, err := protocol.Decode(frame[:n])
		if err != nil {
			continue
		}
		switch m := msg.(type) {
		case *protocol.HandshakeResponse:
			if pending == 0 || m.ReceiverIndex != pending || m.SenderIndex == 0 {
				continue
			}
			keys, cfg, err := initiator.ConsumeResponse(m)
			if err != nil {
				continue
			}
			if cfg.VirtualIP != active.config.VirtualIP || cfg.PrefixLen != active.config.PrefixLen ||
				cfg.MTU != active.config.MTU || cfg.DNS != active.config.DNS || cfg.FullTunnel != active.config.FullTunnel {
				keys.Zero()
				return ErrConfigChanged
			}
			cipher, err := veilcrypto.NewCipher(keys)
			keys.Zero()
			if err != nil {
				return fmt.Errorf("tạo khóa rekey: %w", err)
			}
			fresh := session{pending, m.SenderIndex, cipher, cfg}
			r.mu.Lock()
			if r.stopped {
				r.mu.Unlock()
				return net.ErrClosed
			}
			err = fresh.writeData(conn, nil, nil, nil)
			if err == nil {
				r.previous, r.previousCreated = r.current, r.created
				r.current, r.created, r.lastSent = fresh, time.Now(), time.Now()
			}
			r.mu.Unlock()
			if err != nil {
				if isTemporaryUDPError(err) {
					continue
				}
				return err
			}
			pending, tried, nextTry = 0, 0, time.Time{}
		case *protocol.Data:
			r.mu.Lock()
			decrypt := r.current
			born := r.created
			if m.ReceiverIndex != decrypt.localIndex {
				decrypt, born = r.previous, r.previousCreated
			}
			r.mu.Unlock()
			if decrypt.cipher == nil || decrypt.localIndex != m.ReceiverIndex || veilcrypto.KeyExpired(born, time.Now()) {
				continue
			}
			opened, err := decrypt.cipher.Open(packet[:0], m.Counter, m.Ciphertext)
			if err != nil || len(opened) == 0 {
				continue
			}
			if len(opened) >= 2 && opened[0] == 0 && opened[1] == 1 {
				return ErrDisconnected
			}
			if len(opened) < 20 || opened[0]>>4 != 4 {
				continue
			}
			if err := writePacket(dst, opened); err != nil {
				return fmt.Errorf("ghi DATA vào TUN: %w", err)
			}
		}
	}
}
