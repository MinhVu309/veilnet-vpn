// Command veilnet provides the VeilNet client utilities.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	veilnetcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("veilnet", config.Version)
		fmt.Println("usage: veilnet genkey|pubkey [private-key]")
		return
	}

	switch os.Args[1] {
	case "genkey":
		pair, err := veilnetcrypto.GenerateKeyPair()
		if err != nil {
			fmt.Fprintf(os.Stderr, "genkey: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(veilnetcrypto.EncodeKey(pair.Private))
	case "pubkey":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: veilnet pubkey <private-key-base64>")
			os.Exit(1)
		}
		private, err := veilnetcrypto.ParseKey(strings.TrimSpace(os.Args[2]))
		if err != nil {
			fmt.Fprintf(os.Stderr, "pubkey: %v\n", err)
			os.Exit(1)
		}
		public, err := veilnetcrypto.PublicKeyFromPrivate(private)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pubkey: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(veilnetcrypto.EncodeKey(public))
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}
