package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Type là byte đầu tiên của mọi gói.
type Type uint8

// Các loại gói.
const (
	TypeInit   Type = 0x01 // HANDSHAKE_INIT, client -> server
	TypeResp   Type = 0x02 // HANDSHAKE_RESP, server -> client
	TypeCookie Type = 0x03 // COOKIE_REPLY, server -> client (để dành)
	TypeData   Type = 0x04 // DATA, hai chiều
)

// String trả tên gói dùng khi log.
func (t Type) String() string {
	switch t {
	case TypeInit:
		return "HANDSHAKE_INIT"
	case TypeResp:
		return "HANDSHAKE_RESP"
	case TypeCookie:
		return "COOKIE_REPLY"
	case TypeData:
		return "DATA"
	default:
		return fmt.Sprintf("Type(0x%02x)", uint8(t))
	}
}

// Kích thước các trường và gói, tính bằng byte.
const (
	HeaderLen    = 4  // type 1 + reserved 3
	KeyLen       = 32 // khóa công khai X25519
	TagLen       = 16 // tag Poly1305
	MACLen       = 16 // mac1, mac2
	TimestampLen = 12 // TAI64N
	NonceLen     = 24 // nonce XChaCha20 của COOKIE_REPLY

	EncStaticLen    = KeyLen + TagLen          // 48
	EncTimestampLen = TimestampLen + TagLen    // 28
	EncConfigLen    = TunnelConfigLen + TagLen // 32
	EncCookieLen    = 16 + TagLen              // 32

	InitLen         = 148
	RespLen         = 108
	CookieReplyLen  = 64
	DataHeaderLen   = 16 // type 1 + rsv 3 + receiver_idx 4 + counter 8
	MinDataLen      = DataHeaderLen + TagLen
	InitMAC1Offset  = InitLen - 2*MACLen // mac1 tính trên gói[:InitMAC1Offset]
	InitMAC2Offset  = InitLen - MACLen
	RespMAC1Offset  = RespLen - 2*MACLen
	RespMAC2Offset  = RespLen - MACLen
	MaxDataOverhead = DataHeaderLen + TagLen // 32 byte cộng thêm vào mỗi gói IP
)

// Lỗi khi giải mã. Dùng errors.Is để kiểm.
var (
	ErrTooShort    = errors.New("protocol: gói quá ngắn")
	ErrLength      = errors.New("protocol: sai độ dài gói")
	ErrUnknownType = errors.New("protocol: loại gói không hỗ trợ")
	ErrReserved    = errors.New("protocol: byte reserved khác 0")
	ErrConfig      = errors.New("protocol: TunnelConfig không hợp lệ")
)

// Message là một gói đã giải mã: *HandshakeInit, *HandshakeResponse, *CookieReply hoặc *Data.
type Message interface {
	Type() Type
	// AppendTo nối bố cục byte của gói vào dst và trả slice mới.
	AppendTo(dst []byte) []byte
}

// PeekType đọc và kiểm phần đầu 4 byte mà không giải mã phần còn lại.
func PeekType(b []byte) (Type, error) {
	if len(b) < HeaderLen {
		return 0, fmt.Errorf("%w: %d byte", ErrTooShort, len(b))
	}
	if b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return 0, ErrReserved
	}
	t := Type(b[0])
	switch t {
	case TypeInit, TypeResp, TypeCookie, TypeData:
		return t, nil
	default:
		return 0, fmt.Errorf("%w: 0x%02x", ErrUnknownType, b[0])
	}
}

// Decode giải mã một gói UDP. Với DATA, Ciphertext trỏ vào chính b (không
// sao chép): người gọi không được dùng lại b khi còn giữ kết quả.
func Decode(b []byte) (Message, error) {
	t, err := PeekType(b)
	if err != nil {
		return nil, err
	}
	var m interface {
		Message
		decode([]byte) error
	}
	switch t {
	case TypeInit:
		m = new(HandshakeInit)
	case TypeResp:
		m = new(HandshakeResponse)
	case TypeCookie:
		m = new(CookieReply)
	default: // TypeData, PeekType đã loại các loại khác
		m = new(Data)
	}
	if err := m.decode(b); err != nil {
		return nil, err
	}
	return m, nil
}

// Encode trả bố cục byte của m trong một slice mới.
func Encode(m Message) []byte {
	return m.AppendTo(nil)
}

func appendHeader(dst []byte, t Type) []byte {
	return append(dst, byte(t), 0, 0, 0)
}

func checkLen(b []byte, t Type, want int) error {
	if len(b) != want {
		return fmt.Errorf("%w: %s cần %d byte, nhận %d", ErrLength, t, want, len(b))
	}
	return nil
}

var le = binary.LittleEndian
