package protocol

import "fmt"

// HandshakeInit là gói HANDSHAKE_INIT (148 byte).
//
//	type 1 · rsv 3 · sender_idx 4 · ephemeral 32 · enc_static 48 ·
//	enc_timestamp 28 · mac1 16 · mac2 16
type HandshakeInit struct {
	SenderIndex  uint32
	Ephemeral    [KeyLen]byte
	EncStatic    [EncStaticLen]byte
	EncTimestamp [EncTimestampLen]byte
	MAC1         [MACLen]byte
	MAC2         [MACLen]byte
}

// Type trả TypeInit.
func (*HandshakeInit) Type() Type { return TypeInit }

// AppendTo nối 148 byte của gói vào dst.
func (m *HandshakeInit) AppendTo(dst []byte) []byte {
	dst = appendHeader(dst, TypeInit)
	dst = le.AppendUint32(dst, m.SenderIndex)
	dst = append(dst, m.Ephemeral[:]...)
	dst = append(dst, m.EncStatic[:]...)
	dst = append(dst, m.EncTimestamp[:]...)
	dst = append(dst, m.MAC1[:]...)
	return append(dst, m.MAC2[:]...)
}

func (m *HandshakeInit) decode(b []byte) error {
	if err := checkLen(b, TypeInit, InitLen); err != nil {
		return err
	}
	m.SenderIndex = le.Uint32(b[4:8])
	off := 8
	off += copy(m.Ephemeral[:], b[off:])
	off += copy(m.EncStatic[:], b[off:])
	off += copy(m.EncTimestamp[:], b[off:])
	off += copy(m.MAC1[:], b[off:])
	copy(m.MAC2[:], b[off:])
	return nil
}

// HandshakeResponse là gói HANDSHAKE_RESP (108 byte).
//
//	type 1 · rsv 3 · sender_idx 4 · receiver_idx 4 · ephemeral 32 ·
//	enc_config 32 · mac1 16 · mac2 16
type HandshakeResponse struct {
	SenderIndex   uint32
	ReceiverIndex uint32
	Ephemeral     [KeyLen]byte
	EncConfig     [EncConfigLen]byte
	MAC1          [MACLen]byte
	MAC2          [MACLen]byte
}

// Type trả TypeResp.
func (*HandshakeResponse) Type() Type { return TypeResp }

// AppendTo nối 108 byte của gói vào dst.
func (m *HandshakeResponse) AppendTo(dst []byte) []byte {
	dst = appendHeader(dst, TypeResp)
	dst = le.AppendUint32(dst, m.SenderIndex)
	dst = le.AppendUint32(dst, m.ReceiverIndex)
	dst = append(dst, m.Ephemeral[:]...)
	dst = append(dst, m.EncConfig[:]...)
	dst = append(dst, m.MAC1[:]...)
	return append(dst, m.MAC2[:]...)
}

func (m *HandshakeResponse) decode(b []byte) error {
	if err := checkLen(b, TypeResp, RespLen); err != nil {
		return err
	}
	m.SenderIndex = le.Uint32(b[4:8])
	m.ReceiverIndex = le.Uint32(b[8:12])
	off := 12
	off += copy(m.Ephemeral[:], b[off:])
	off += copy(m.EncConfig[:], b[off:])
	off += copy(m.MAC1[:], b[off:])
	copy(m.MAC2[:], b[off:])
	return nil
}

// CookieReply là gói COOKIE_REPLY (64 byte). Để dành cho chống DoS, chưa dùng.
//
//	type 1 · rsv 3 · receiver_idx 4 · nonce 24 · enc_cookie 32
type CookieReply struct {
	ReceiverIndex uint32
	Nonce         [NonceLen]byte
	EncCookie     [EncCookieLen]byte
}

// Type trả TypeCookie.
func (*CookieReply) Type() Type { return TypeCookie }

// AppendTo nối 64 byte của gói vào dst.
func (m *CookieReply) AppendTo(dst []byte) []byte {
	dst = appendHeader(dst, TypeCookie)
	dst = le.AppendUint32(dst, m.ReceiverIndex)
	dst = append(dst, m.Nonce[:]...)
	return append(dst, m.EncCookie[:]...)
}

func (m *CookieReply) decode(b []byte) error {
	if err := checkLen(b, TypeCookie, CookieReplyLen); err != nil {
		return err
	}
	m.ReceiverIndex = le.Uint32(b[4:8])
	copy(m.Nonce[:], b[8:])
	copy(m.EncCookie[:], b[8+NonceLen:])
	return nil
}

// Data là gói DATA (16 byte đầu + ciphertext).
//
//	type 1 · rsv 3 · receiver_idx 4 · counter 8 · ciphertext (gói IP + tag 16)
//
// Ciphertext gồm cả tag nên dài ít nhất TagLen. Plaintext rỗng là keepalive.
type Data struct {
	ReceiverIndex uint32
	Counter       uint64
	Ciphertext    []byte
}

// Type trả TypeData.
func (*Data) Type() Type { return TypeData }

// AppendTo nối gói vào dst.
func (m *Data) AppendTo(dst []byte) []byte {
	dst = AppendDataHeader(dst, m.ReceiverIndex, m.Counter)
	return append(dst, m.Ciphertext...)
}

func (m *Data) decode(b []byte) error {
	if len(b) < MinDataLen {
		return fmt.Errorf("%w: DATA cần ít nhất %d byte, nhận %d", ErrTooShort, MinDataLen, len(b))
	}
	m.ReceiverIndex = le.Uint32(b[4:8])
	m.Counter = le.Uint64(b[8:16])
	m.Ciphertext = b[DataHeaderLen:]
	return nil
}

// AppendDataHeader nối 16 byte đầu của gói DATA vào dst. Dùng ở đường nóng
// để Seal ghi ciphertext ngay sau header, tránh sao chép thêm.
func AppendDataHeader(dst []byte, receiverIndex uint32, counter uint64) []byte {
	dst = appendHeader(dst, TypeData)
	dst = le.AppendUint32(dst, receiverIndex)
	return le.AppendUint64(dst, counter)
}
