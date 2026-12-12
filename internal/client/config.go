package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	veilcrypto "github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"gopkg.in/yaml.v3"
)

type clientConfig struct {
	Interface struct {
		Name           string
		PrivateKey     string `yaml:"privateKey"`
		PrivateKeyFile string `yaml:"privateKeyFile"`
		Address        netip.Prefix
		MTU            int
	}
	Server struct {
		Endpoint  string
		PublicKey string `yaml:"publicKey"`
	}
	Routing struct {
		Mode        string
		SplitRoutes []netip.Prefix `yaml:"splitRoutes"`
	}
}

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,14}$`)

var yamlLine = regexp.MustCompile("line [0-9]+")

// yamlError giữ nguyên nguyên nhân cho errors.As và tránh in dữ liệu có thể chứa khóa.
type yamlError struct{ cause error }

func (e yamlError) Error() string {
	if line := yamlLine.FindString(e.cause.Error()); line != "" {
		return "YAML client không hợp lệ (" + strings.Replace(line, "line ", "dòng ", 1) + ")"
	}
	return "YAML client không hợp lệ"
}
func (e yamlError) Unwrap() error { return e.cause }

func loadConfig(path string) (clientConfig, error) {
	var cfg clientConfig
	data, err := os.ReadFile(path) // #nosec G304 -- người vận hành chọn đường dẫn bằng -c.
	if err != nil {
		return cfg, fmt.Errorf("đọc cấu hình client: %w", err)
	}
	defer clear(data)
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, yamlError{err}
	}
	if cfg.Interface.Name == "" {
		return cfg, errors.New("thiếu interface.name")
	}
	if !interfaceName.MatchString(cfg.Interface.Name) || cfg.Interface.Name == "." || cfg.Interface.Name == ".." {
		return cfg, errors.New("interface.name không hợp lệ")
	}
	host, port, err := net.SplitHostPort(cfg.Server.Endpoint)
	if err != nil {
		return cfg, errors.New("server.endpoint phải có dạng máy-chủ:cổng")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || host == "" {
		return cfg, errors.New("server.endpoint cần máy chủ và cổng từ 1 đến 65535")
	}
	return cfg, nil
}

func secureKeys(path string, cfg clientConfig) (veilcrypto.KeyPair, [32]byte, error) {
	var pair veilcrypto.KeyPair
	var serverKey [32]byte
	text := cfg.Interface.PrivateKey
	keyFile := cfg.Interface.PrivateKeyFile
	if (text == "") == (keyFile == "") {
		return pair, serverKey, errors.New("cần đúng một trong interface.privateKey và interface.privateKeyFile")
	}
	source := path
	if keyFile != "" {
		source = keyFile
		if !filepath.IsAbs(source) {
			source = filepath.Join(filepath.Dir(path), source)
		}
	}
	info, err := os.Stat(source)
	if err != nil {
		return pair, serverKey, fmt.Errorf("kiểm tra quyền tệp khóa client: %w", err)
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return pair, serverKey, errors.New("tệp chứa khóa riêng client phải là tệp thường và chỉ chủ sở hữu có quyền truy cập")
	}
	if keyFile != "" {
		data, err := os.ReadFile(source) // #nosec G304 -- đường dẫn do người vận hành cấu hình.
		if err != nil {
			return pair, serverKey, fmt.Errorf("đọc tệp khóa client: %w", err)
		}
		defer clear(data)
		text = strings.TrimSpace(string(data))
	}
	serverKey, err = veilcrypto.ParseKey(cfg.Server.PublicKey)
	if err != nil {
		return pair, serverKey, errors.New("server.publicKey phải là khóa base64 32 byte")
	}
	pair.Private, err = veilcrypto.ParseKey(text)
	if err != nil {
		return pair, serverKey, errors.New("khóa riêng client phải là khóa base64 32 byte")
	}
	pair.Public, err = veilcrypto.PublicKeyFromPrivate(pair.Private)
	if err != nil {
		return veilcrypto.KeyPair{}, serverKey, fmt.Errorf("tạo khóa công khai client: %w", err)
	}
	return pair, serverKey, nil
}
