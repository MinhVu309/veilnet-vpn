package client

import (
	"net"
	"sync"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

type sessionOutput struct {
	conn net.Conn
	mu   sync.Mutex
	done bool
}

func (o *sessionOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return 0, net.ErrClosed
	}
	return o.conn.Write(p)
}

// disconnect ngừng DATA đi ra rồi thử báo server trong thời gian giới hạn.
// Dù peer đã tắt, client vẫn tiếp tục khôi phục mạng và đóng TUN.
func (o *sessionOutput) disconnect(s session) {
	const timeout = 250 * time.Millisecond
	// Giới hạn cả lần ghi đang giữ khóa và lần ghi thông báo ngắt sau đó.
	if err := o.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.done = true
	if err := o.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return
	}
	counter, sealed, err := s.cipher.Seal(nil, []byte{0x00, 0x01})
	if err != nil {
		return
	}
	msg := protocol.Data{ReceiverIndex: s.peerIndex, Counter: counter, Ciphertext: sealed}
	_ = writePacket(o.conn, msg.AppendTo(nil))
}
