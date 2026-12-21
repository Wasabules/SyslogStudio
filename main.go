package main

import (
	"embed"
	"io/fs"
	"log"
	"os"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/autostart"
	"SyslogStudio/internal/webview"
)

// The tray icon. Windows wants an .ico; everything else takes the PNG.
//
//go:embed build/windows/icon.ico
var trayIconWindows []byte

//go:embed build/appicon.png
var trayIconOther []byte

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// The service, the headless mode and the service commands are the same
	// executable started differently; none of them opens a window.
	if handled, code := runCommandLine(os.Args[1:]); handled {
		os.Exit(code)
	}
	waitAfterUpdate(os.Args[1:])

	distFS, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal("Failed to create sub FS:", err)
	}
	err = webview.Run(webview.Options{
		App: app.Options{
			Background: hasArg(os.Args[1:], autostart.BackgroundFlag),
			TrayPNG:    trayIconOther,
			TrayICO:    trayIconWindows,
		},
		Assets: distFS,
	})
	if err != nil {
		log.Fatal("Error:", err)
	}
}
