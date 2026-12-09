// Package protocol mã hóa và giải mã các gói tin VeilNet: HANDSHAKE_INIT,
// HANDSHAKE_RESP, COOKIE_REPLY và DATA, cùng khối TunnelConfig. Chủ: Vũ.
//
// Định dạng theo docs/protocol.md (nguồn sự thật). Số nguyên little-endian,
// địa chỉ IPv4 giữ nguyên 4 byte theo thứ tự mạng. Mọi gói bắt đầu bằng
// type (1 byte) và 3 byte reserved phải bằng 0.
//
// Package chỉ xử lý bố cục byte. Mã hóa, mac1/mac2 và chống phát lại thuộc
// internal/crypto.
package protocol
