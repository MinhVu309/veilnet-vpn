package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"gopkg.in/yaml.v3"
)

// Trạng thái gửi lên giao diện.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateError        = "error"
)

// engine là phần điều khiển client VeilNet theo từng hệ điều hành.
type engine interface {
	// Up khởi động tunnel và chờ tới khi kết nối xong hoặc lỗi.
	Up(ctx context.Context, path string) error
	// Down ngắt tunnel đang chạy.
	Down(ctx context.Context) error
	// Status trả chuỗi trạng thái như lệnh `veilnet status`.
	Status(ctx context.Context) (string, error)
	// Close dọn phần client nằm trong tiến trình GUI trước khi thoát.
	Close(ctx context.Context) error
}

// Status là ảnh chụp trạng thái cho giao diện.
type Status struct {
	State          string  `json:"state"`
	Message        string  `json:"message"`
	ConfigPath     string  `json:"configPath"`
	ConfigName     string  `json:"configName"`
	VirtualIP      string  `json:"virtualIp"`
	RxRate         float64 `json:"rxRate"`
	TxRate         float64 `json:"txRate"`
	RxBytes        uint64  `json:"rxBytes"`
	TxBytes        uint64  `json:"txBytes"`
	StatsSupported bool    `json:"statsSupported"`
	ConnectedFor   int64   `json:"connectedFor"`
}

// App là đối tượng Wails bind cho frontend.
type App struct {
	ctx    context.Context
	engine engine
	stats  func(iface string) (rx, tx uint64, ok bool)
	now    func() time.Time

	mu        sync.Mutex
	path      string
	iface     string
	starting  bool
	startErr  error
	since     time.Time
	last      sample
	upCancel  context.CancelFunc
	upDone    chan struct{}
	lastState string
}

type sample struct {
	at     time.Time
	rx, tx uint64
	ok     bool
}

// NewApp tạo App với engine cho hệ điều hành hiện tại.
func NewApp(e engine) *App {
	return &App{engine: e, stats: readInterfaceStats, now: time.Now, iface: "veilnet0"}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if len(os.Args) > 1 && strings.HasSuffix(os.Args[1], ".yaml") {
		_ = a.UseConfig(os.Args[1])
	}
}

// shutdown chạy khi đóng cửa sổ. Trên Linux VPN vẫn chạy nền; trên Windows client
// nằm trong tiến trình này nên phải chờ Close trả lại route và DNS rồi mới thoát.
func (a *App) shutdown(context.Context) {
	a.mu.Lock()
	cancel := a.upCancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	if err := a.engine.Close(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "đóng VeilNet:", err)
	}
}

// ChooseConfig mở hộp thoại chọn file veilnet.yaml.
func (a *App) ChooseConfig() (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title:            "Chọn file cấu hình VeilNet",
		DefaultDirectory: defaultConfigDir(),
		Filters:          []runtime.FileFilter{{DisplayName: "Cấu hình VeilNet (*.yaml, *.yml)", Pattern: "*.yaml;*.yml"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, a.UseConfig(path)
}

// UseConfig kiểm tra file cấu hình và ghi nhớ để bật tunnel.
func (a *App) UseConfig(path string) error {
	iface, err := interfaceName(path)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.path, a.iface = path, iface
	return nil
}

// Connect bật tunnel ở nền; giao diện theo dõi qua Status.
func (a *App) Connect() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path == "" {
		return errors.New("hãy chọn file cấu hình veilnet.yaml trước")
	}
	if a.starting {
		return nil
	}
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.starting, a.startErr, a.upCancel, a.upDone = true, nil, cancel, done
	path := a.path
	go func() {
		defer close(done)
		defer cancel()
		err := a.engine.Up(ctx, path)
		a.mu.Lock()
		defer a.mu.Unlock()
		a.starting = false
		if err != nil && ctx.Err() == nil {
			a.startErr = err
		}
	}()
	return nil
}

// Disconnect ngắt tunnel, kể cả khi đang bắt tay.
func (a *App) Disconnect() error {
	a.mu.Lock()
	cancel, done := a.upCancel, a.upDone
	a.mu.Unlock()
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	err := a.engine.Down(ctx)
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	a.mu.Lock()
	a.startErr = nil
	a.mu.Unlock()
	return err
}

// Status trả trạng thái hiện tại, IP ảo và tốc độ rx/tx (byte/giây).
func (a *App) Status() Status {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	text, err := a.engine.Status(ctx)

	a.mu.Lock()
	defer a.mu.Unlock()
	st := Status{ConfigPath: a.path, ConfigName: baseName(a.path)}
	switch {
	case err != nil:
		st.State, st.Message = StateError, err.Error()
	default:
		st.State, st.VirtualIP, st.Message = parseStatus(text)
	}
	if a.starting && st.State != StateConnected {
		st.State, st.Message = StateConnecting, "Đang bắt tay..."
	}
	if !a.starting && a.startErr != nil && st.State != StateConnected {
		st.State, st.Message = StateError, a.startErr.Error()
	}
	if st.State == StateConnected && st.VirtualIP == "" {
		st.VirtualIP = interfaceIPv4(a.iface)
	}

	now := a.now()
	if st.State == StateConnected {
		if a.lastState != StateConnected || a.since.IsZero() {
			a.since = now
		}
		st.ConnectedFor = int64(now.Sub(a.since) / time.Second)
		rx, tx, ok := a.stats(a.iface)
		st.StatsSupported = ok
		if ok {
			st.RxBytes, st.TxBytes = rx, tx
			st.RxRate, st.TxRate = rates(a.last, sample{at: now, rx: rx, tx: tx, ok: true})
			a.last = sample{at: now, rx: rx, tx: tx, ok: true}
		}
	} else {
		a.since, a.last = time.Time{}, sample{}
	}
	a.lastState = st.State
	return st
}

// parseStatus đọc chuỗi trạng thái của client, ví dụ
// "Đã kết nối · IP 10.8.0.2/24 · MTU 1400".
func parseStatus(text string) (state, ip, message string) {
	text = strings.TrimSpace(text)
	switch {
	case strings.HasPrefix(text, "Đã kết nối"):
		for part := range strings.SplitSeq(text, "·") {
			part = strings.TrimSpace(part)
			if v, ok := strings.CutPrefix(part, "IP "); ok {
				ip, _, _ = strings.Cut(v, "/")
			}
		}
		return StateConnected, ip, "Đã kết nối"
	case strings.HasPrefix(text, "Đang kết nối"):
		return StateConnecting, "", "Đang bắt tay..."
	case strings.Contains(text, "Lỗi gần nhất:"):
		_, last, _ := strings.Cut(text, "Lỗi gần nhất:")
		return StateError, "", strings.TrimSpace(last)
	default:
		return StateDisconnected, "", "Sẵn sàng kết nối"
	}
}

func rates(prev, cur sample) (rx, tx float64) {
	if !prev.ok || !cur.at.After(prev.at) || cur.rx < prev.rx || cur.tx < prev.tx {
		return 0, 0
	}
	sec := cur.at.Sub(prev.at).Seconds()
	return float64(cur.rx-prev.rx) / sec, float64(cur.tx-prev.tx) / sec
}

// interfaceName chỉ đọc interface.name, không giữ khóa riêng trong bộ nhớ lâu.
func interfaceName(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- người dùng tự chọn file cấu hình.
	if err != nil {
		return "", fmt.Errorf("đọc cấu hình: %w", err)
	}
	defer clear(data)
	var cfg struct {
		Interface struct {
			Name string `yaml:"name"`
		} `yaml:"interface"`
		Server struct {
			Endpoint string `yaml:"endpoint"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return "", errors.New("file không phải cấu hình VeilNet hợp lệ")
	}
	if cfg.Server.Endpoint == "" {
		return "", errors.New("file cấu hình thiếu server.endpoint")
	}
	if cfg.Interface.Name == "" {
		return "veilnet0", nil
	}
	return cfg.Interface.Name, nil
}

func interfaceIPv4(name string) string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

// defaultConfigDir mở sẵn thư mục Downloads của người gọi sudo (file tải từ web admin nằm ở đó).
func defaultConfigDir() string {
	home, err := os.UserHomeDir()
	if user := os.Getenv("SUDO_USER"); user != "" && !strings.ContainsAny(user, `/\.`) {
		home, err = "/home/"+user, nil
	}
	if err != nil {
		return ""
	}
	dir := home + "/Downloads"
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir
	}
	return ""
}

func baseName(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}
