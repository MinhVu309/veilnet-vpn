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
		BackgroundColour: &options.RGBA{R: 98, G: 167, B: 234, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind:             []any{app},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
