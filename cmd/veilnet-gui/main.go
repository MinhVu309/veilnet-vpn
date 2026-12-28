// Command veilnet-gui là app client VeilNet tối giản (Wails): chọn cấu hình,
// bật/tắt tunnel, xem trạng thái, IP ảo và tốc độ.
package main

import (
	"embed"
	"fmt"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp(newEngine())
	err := wails.Run(&options.App{
		Title:            "VeilNet",
		Width:            420,
		Height:           720,
		MinWidth:         360,
		MinHeight:        620,
		BackgroundColour: &options.RGBA{R: 16, G: 35, B: 31, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind:             []any{app},
		// Thanh tiêu đề cùng màu nền tối của giao diện (Windows 11).
		Windows: &windows.Options{
			Theme: windows.Dark,
			CustomTheme: &windows.ThemeSettings{
				DarkModeTitleBar:          windows.RGB(16, 35, 31),
				DarkModeTitleBarInactive:  windows.RGB(16, 35, 31),
				DarkModeTitleText:         windows.RGB(238, 245, 242),
				DarkModeTitleTextInactive: windows.RGB(165, 189, 181),
				DarkModeBorder:            windows.RGB(78, 133, 118),
				DarkModeBorderInactive:    windows.RGB(16, 35, 31),
			},
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
