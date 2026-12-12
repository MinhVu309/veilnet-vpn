//go:build linux

package client

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const maxResolverSize = 64 * 1024

type resolverFile struct {
	path   string
	backup string
}

func resolverForControl(dir string) resolverFile {
	return resolverFile{"/etc/resolv.conf", filepath.Join(dir, "resolv.conf.bak")}
}

// replace và restore chạy khi giữ khóa của client. Ghi vào tệp gốc để hỗ trợ
// resolv.conf được bind mount trong lab, nơi rename tệp đích không thực hiện được.
func (r resolverFile) replace(dns netip.Addr) (func() error, error) {
	file, err := openRegular(r.path, os.O_RDWR)
	if err != nil {
		return nil, fmt.Errorf("mở resolv.conf (tệp thường hoặc dùng systemd-resolved): %w", err)
	}
	defer func() { _ = file.Close() }()
	old, err := readResolver(file)
	if err != nil {
		return nil, fmt.Errorf("đọc DNS trước khi đổi: %w", err)
	}
	if err := publishResolverBackup(r.backup, old); err != nil {
		return nil, fmt.Errorf("lưu bản sao DNS: %w", err)
	}
	if err := overwriteResolver(file, []byte("nameserver "+dns.String()+"\n")); err != nil {
		return nil, errors.Join(fmt.Errorf("áp dụng DNS VPN: %w", err), r.restore())
	}
	return r.restore, nil
}

func (r resolverFile) restore() error {
	backup, err := openRegular(r.backup, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mở bản sao DNS: %w", err)
	}
	defer func() { _ = backup.Close() }()
	info, err := backup.Stat()
	if err != nil {
		return fmt.Errorf("kiểm tra bản sao DNS: %w", err)
	}
	if info.Mode().Perm() != 0o600 {
		return errors.New("bản sao DNS phải có quyền 0600")
	}
	old, err := readResolver(backup)
	if err != nil {
		return fmt.Errorf("đọc bản sao DNS: %w", err)
	}
	file, err := openRegular(r.path, os.O_RDWR)
	if err != nil {
		return fmt.Errorf("mở resolv.conf để khôi phục DNS: %w", err)
	}
	if err := errors.Join(overwriteResolver(file, old), file.Close()); err != nil {
		return fmt.Errorf("khôi phục resolv.conf: %w", err)
	}
	// Giữ bản sao trên đĩa nếu chưa ghi và đồng bộ DNS thành công.
	if err := os.Remove(r.backup); err != nil {
		return fmt.Errorf("dọn bản sao DNS sau khi khôi phục: %w", err)
	}
	return nil
}

func openRegular(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) // #nosec G304 -- dùng tệp trạng thái client hoặc DNS hệ thống.
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Join(errors.New("đường dẫn không phải tệp thường"), file.Close())
	}
	return file, nil
}

func readResolver(f *os.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxResolverSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResolverSize {
		return nil, errors.New("tệp DNS vượt quá 64 KiB")
	}
	return data, nil
}

func publishResolverBackup(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".resolv.conf-*.tmp") // #nosec G304 -- tạo tệp trong thư mục giữ khóa.
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := errors.Join(overwriteResolver(f, data), f.Close()); err != nil {
		return err
	}
	// Link chỉ công bố bản sao hoàn chỉnh và không ghi đè bản sao đang tồn tại.
	return os.Link(f.Name(), path)
}

func overwriteResolver(f *os.File, data []byte) error {
	if _, err := f.WriteAt(data, 0); err != nil {
		return err
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		return err
	}
	return f.Sync()
}
