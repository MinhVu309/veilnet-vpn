//go:build !race

package crypto

import "testing"

// Vòng nóng Seal/Open phải không cấp phát khi người gọi cấp sẵn dst (VI-06).
// Không chạy với -race vì bộ phát hiện race tự cấp phát.
func TestDataCipherZeroAlloc(t *testing.T) {
	keys := SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}}
	sender, err := NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 1400)
	sealDst := make([]byte, 0, len(packet)+16)
	openDst := make([]byte, 0, len(packet))

	allocs := testing.AllocsPerRun(200, func() {
		counter, out, err := sender.Seal(sealDst[:0], packet)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := receiver.Open(openDst[:0], counter, out); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("Seal+Open cấp phát %v lần/gói, mong đợi 0", allocs)
	}
}
