package protocol

import (
	"bytes"
	"testing"
)

// FuzzDecode: Decode không được panic; gói giải mã được thì encode lại phải
// ra đúng các byte ban đầu.
//
//	go test -run=^$ -fuzz=FuzzDecode -fuzztime=5m ./internal/protocol
func FuzzDecode(f *testing.F) {
	f.Add(Encode(sampleInit()))
	f.Add(Encode(sampleResp()))
	f.Add(Encode(sampleCookie()))
	f.Add(Encode(&Data{ReceiverIndex: 1, Counter: 2, Ciphertext: make([]byte, TagLen+20)}))
	f.Add([]byte{})
	f.Add([]byte{4, 0, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Decode(b)
		if err != nil {
			return
		}
		if out := Encode(m); !bytes.Equal(out, b) {
			t.Fatalf("encode(decode(b)) != b\n in % x\nout % x", b, out)
		}
	})
}

// FuzzTunnelConfig: UnmarshalBinary không panic và round-trip ổn định.
func FuzzTunnelConfig(f *testing.F) {
	f.Add([]byte{10, 8, 0, 2, 24, 1, 0x78, 0x05, 1, 1, 1, 1, 15, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		var c TunnelConfig
		if err := c.UnmarshalBinary(b); err != nil {
			return
		}
		out, err := c.MarshalBinary()
		if err != nil {
			t.Fatalf("Marshal sau Unmarshal lỗi: %v", err)
		}
		if !bytes.Equal(out, b) {
			t.Fatalf("round-trip lệch\n in % x\nout % x", b, out)
		}
	})
}
