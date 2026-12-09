package protocol

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func fill(b []byte, start byte) {
	for i := range b {
		b[i] = start + byte(i)
	}
}

func sampleInit() *HandshakeInit {
	m := &HandshakeInit{SenderIndex: 0xA1B2C3D4}
	fill(m.Ephemeral[:], 1)
	fill(m.EncStatic[:], 40)
	fill(m.EncTimestamp[:], 100)
	fill(m.MAC1[:], 150)
	fill(m.MAC2[:], 200)
	return m
}

func sampleResp() *HandshakeResponse {
	m := &HandshakeResponse{SenderIndex: 7, ReceiverIndex: 0xFFFFFFFF}
	fill(m.Ephemeral[:], 3)
	fill(m.EncConfig[:], 50)
	fill(m.MAC1[:], 90)
	fill(m.MAC2[:], 120)
	return m
}

func sampleCookie() *CookieReply {
	m := &CookieReply{ReceiverIndex: 42}
	fill(m.Nonce[:], 9)
	fill(m.EncCookie[:], 77)
	return m
}

func TestRoundTrip(t *testing.T) {
	ct := make([]byte, 1400+TagLen)
	fill(ct, 5)
	tests := []struct {
		name    string
		msg     Message
		wantLen int
	}{
		{"init", sampleInit(), InitLen},
		{"resp", sampleResp(), RespLen},
		{"cookie", sampleCookie(), CookieReplyLen},
		{"data keepalive", &Data{ReceiverIndex: 1, Counter: 0, Ciphertext: make([]byte, TagLen)}, MinDataLen},
		{"data full", &Data{ReceiverIndex: 9, Counter: 1<<64 - 1, Ciphertext: ct}, DataHeaderLen + len(ct)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := Encode(tt.msg)
			if len(b) != tt.wantLen {
				t.Fatalf("len = %d, muốn %d", len(b), tt.wantLen)
			}
			if Type(b[0]) != tt.msg.Type() || b[1]|b[2]|b[3] != 0 {
				t.Fatalf("header sai: % x", b[:4])
			}
			got, err := Decode(b)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !reflect.DeepEqual(got, tt.msg) {
				t.Fatalf("round-trip lệch:\n got %+v\nwant %+v", got, tt.msg)
			}
			if again := Encode(got); !bytes.Equal(again, b) {
				t.Fatal("encode lần hai khác lần đầu")
			}
		})
	}
}

func TestLittleEndianLayout(t *testing.T) {
	b := Encode(&Data{ReceiverIndex: 0x04030201, Counter: 0x0807060504030201, Ciphertext: make([]byte, TagLen)})
	want := []byte{0x04, 0, 0, 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8}
	if !bytes.Equal(b[:DataHeaderLen], want) {
		t.Fatalf("header DATA = % x, muốn % x", b[:DataHeaderLen], want)
	}
	ini := Encode(sampleInit())
	if !bytes.Equal(ini[4:8], []byte{0xD4, 0xC3, 0xB2, 0xA1}) {
		t.Fatalf("sender_idx INIT = % x", ini[4:8])
	}
	if ini[InitMAC1Offset] != 150 || ini[InitMAC2Offset] != 200 {
		t.Fatal("offset mac1/mac2 của INIT sai")
	}
	resp := Encode(sampleResp())
	if resp[RespMAC1Offset] != 90 || resp[RespMAC2Offset] != 120 {
		t.Fatal("offset mac1/mac2 của RESP sai")
	}
}

func TestDecodeErrors(t *testing.T) {
	valid := map[Type][]byte{
		TypeInit:   Encode(sampleInit()),
		TypeResp:   Encode(sampleResp()),
		TypeCookie: Encode(sampleCookie()),
		TypeData:   Encode(&Data{Ciphertext: make([]byte, TagLen)}),
	}
	withRsv := append([]byte(nil), valid[TypeData]...)
	withRsv[2] = 1
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"rỗng", nil, ErrTooShort},
		{"3 byte", []byte{4, 0, 0}, ErrTooShort},
		{"type 0", []byte{0, 0, 0, 0}, ErrUnknownType},
		{"type 5", append([]byte{5, 0, 0, 0}, make([]byte, 60)...), ErrUnknownType},
		{"reserved", withRsv, ErrReserved},
		{"init ngắn", valid[TypeInit][:InitLen-1], ErrLength},
		{"init dài", append(append([]byte(nil), valid[TypeInit]...), 0), ErrLength},
		{"resp ngắn", valid[TypeResp][:RespLen-1], ErrLength},
		{"cookie dài", append(append([]byte(nil), valid[TypeCookie]...), 0), ErrLength},
		{"data thiếu tag", valid[TypeData][:MinDataLen-1], ErrTooShort},
		{"data chỉ header", valid[TypeData][:DataHeaderLen], ErrTooShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Decode(tt.in)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, muốn %v", err, tt.want)
			}
			if m != nil {
				t.Fatalf("lỗi thì Message phải là nil, nhận %T", m)
			}
		})
	}
}

func TestDataAliasesInput(t *testing.T) {
	b := Encode(&Data{Ciphertext: make([]byte, TagLen+4)})
	m, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	b[DataHeaderLen] = 0xEE
	if m.(*Data).Ciphertext[0] != 0xEE {
		t.Fatal("Ciphertext phải trỏ vào buffer gốc (không sao chép)")
	}
}

func TestAppendDataHeaderReusesBuffer(t *testing.T) {
	buf := make([]byte, 0, 64)
	out := AppendDataHeader(buf, 1, 2)
	if len(out) != DataHeaderLen || &out[0] != &buf[:1][0] {
		t.Fatal("AppendDataHeader phải ghi vào buffer có sẵn")
	}
}

func TestTypeString(t *testing.T) {
	for typ, want := range map[Type]string{
		TypeInit: "HANDSHAKE_INIT", TypeResp: "HANDSHAKE_RESP",
		TypeCookie: "COOKIE_REPLY", TypeData: "DATA", 0x7f: "Type(0x7f)",
	} {
		if got := typ.String(); got != want {
			t.Errorf("%d.String() = %q, muốn %q", uint8(typ), got, want)
		}
	}
}

func TestTunnelConfigRoundTrip(t *testing.T) {
	tests := []TunnelConfig{
		{VirtualIP: netip.MustParseAddr("10.8.0.2"), PrefixLen: 24, FullTunnel: true, MTU: 1400,
			DNS: netip.MustParseAddr("1.1.1.1"), KeepaliveSeconds: 15},
		{VirtualIP: netip.MustParseAddr("10.8.0.254"), PrefixLen: 32, MTU: 576},
	}
	for _, c := range tests {
		b, err := c.MarshalBinary()
		if err != nil {
			t.Fatalf("Marshal %+v: %v", c, err)
		}
		if len(b) != TunnelConfigLen {
			t.Fatalf("len = %d", len(b))
		}
		var got TunnelConfig
		if err := got.UnmarshalBinary(b); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if got != c {
			t.Fatalf("got %+v, muốn %+v", got, c)
		}
	}
}

func TestTunnelConfigLayout(t *testing.T) {
	c := TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.2"), PrefixLen: 24, FullTunnel: true,
		MTU: 1400, DNS: netip.MustParseAddr("1.1.1.1"), KeepaliveSeconds: 15}
	b, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{10, 8, 0, 2, 24, 1, 0x78, 0x05, 1, 1, 1, 1, 15, 0, 0, 0}
	if !bytes.Equal(b, want) {
		t.Fatalf("% x, muốn % x", b, want)
	}
}

func TestTunnelConfigErrors(t *testing.T) {
	ok := TunnelConfig{VirtualIP: netip.MustParseAddr("10.8.0.2"), PrefixLen: 24, MTU: 1400}
	bad := []TunnelConfig{
		{PrefixLen: 24, MTU: 1400},
		{VirtualIP: netip.MustParseAddr("fd00::2"), PrefixLen: 24, MTU: 1400},
		{VirtualIP: ok.VirtualIP, PrefixLen: 33, MTU: 1400},
		{VirtualIP: ok.VirtualIP, PrefixLen: 24, MTU: 100},
		{VirtualIP: ok.VirtualIP, PrefixLen: 24, MTU: 1400, DNS: netip.MustParseAddr("::1")},
	}
	for _, c := range bad {
		if _, err := c.MarshalBinary(); !errors.Is(err, ErrConfig) {
			t.Errorf("Marshal %+v: err = %v, muốn ErrConfig", c, err)
		}
	}
	good, _ := ok.MarshalBinary()
	mutate := func(i int, v byte) []byte {
		b := append([]byte(nil), good...)
		b[i] = v
		return b
	}
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"ngắn", good[:15], ErrLength},
		{"reserved", mutate(15, 1), ErrReserved},
		{"flag lạ", mutate(5, 0x80), ErrConfig},
		{"prefix lớn", mutate(4, 40), ErrConfig},
		{"mtu nhỏ", mutate(7, 0), ErrConfig},
	}
	for _, tt := range cases {
		var c TunnelConfig
		if err := c.UnmarshalBinary(tt.in); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, muốn %v", tt.name, err, tt.want)
		}
	}
}

func BenchmarkDecodeData(b *testing.B) {
	pkt := Encode(&Data{ReceiverIndex: 1, Counter: 2, Ciphertext: make([]byte, 1400+TagLen)})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Decode(pkt); err != nil {
			b.Fatal(err)
		}
	}
}
