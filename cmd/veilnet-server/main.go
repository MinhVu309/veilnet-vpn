// Command veilnet-server. Khung ban đầu, sẽ được thay ở các việc VU-05 / VH-03.
package main

import (
	"fmt"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
)

func main() {
	fmt.Println("veilnet-server", config.Version)
}
