package tun

// Device transfers one IP packet per read or write.
type Device interface {
	// Read consumes one packet. It returns io.ErrShortBuffer without partial
	// data if buf cannot hold the packet.
	Read(buf []byte) (int, error)
	Write(pkt []byte) (int, error)
	Name() string
	MTU() int
	Close() error
}
