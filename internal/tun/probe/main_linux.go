// Command tunprobe reads one IPv4 ICMP header from a Linux TUN device.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

const icmpProtocol = 1

func main() {
	name := flag.String("name", "vh01tun", "TUN interface name")
	mtu := flag.Int("mtu", 1400, "TUN interface MTU")
	flag.Parse()

	if err := readICMP(*name, *mtu); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func readICMP(name string, mtu int) (err error) {
	device, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return fmt.Errorf("open TUN %q: %w", name, err)
	}
	defer func() {
		if closeErr := device.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close TUN: %w", closeErr))
		}
	}()

	buffers := make([][]byte, device.BatchSize())
	for i := range buffers {
		buffers[i] = make([]byte, 65535)
	}
	sizes := make([]int, len(buffers))
	for {
		n, err := device.Read(buffers, sizes, 0)
		if err != nil {
			return fmt.Errorf("read TUN: %w", err)
		}
		for i := 0; i < n; i++ {
			packet := buffers[i][:sizes[i]]
			if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != icmpProtocol {
				continue
			}
			headerLength := int(packet[0]&0x0f) * 4
			if headerLength < 20 || len(packet) < headerLength {
				continue
			}

			src := netip.AddrFrom4([4]byte(packet[12:16]))
			dst := netip.AddrFrom4([4]byte(packet[16:20]))
			fmt.Printf("IPv4 ICMP src=%s dst=%s ttl=%d bytes=%d\n", src, dst, packet[8], len(packet))
			return nil
		}
	}
}
