//go:build !linux

package netcfg

import (
	"errors"
	"fmt"
)

// Setup cấu hình mạng server trên Linux. Trên hệ điều hành khác trả về errors.ErrUnsupported.
func Setup(_ Config) (Teardown, error) {
	return nil, fmt.Errorf("netcfg: setup Linux network: %w", errors.ErrUnsupported)
}
