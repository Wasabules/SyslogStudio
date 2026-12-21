package main

import (
	"embed"
	"io/fs"
	"log"
	"os"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/autostart"
	"SyslogStudio/internal/native"
)

// The tray icon. Windows wants an .ico; everything else takes the PNG.
//
//go:embed build/windows/icon.ico
var trayIconWindows []byte

//go:embed build/appicon.png
var trayIconOther []byte

// The interface's translations, which the webview has in its own bundle and
// the native window reads from here.
//
//go:embed frontend/src/lib/i18n/*.json
var locales embed.FS

func main() {
	// Gio's package initialisation sends the log to the debugger on Windows
	// whenever the process has no standard error, which a GUI program never
	// has. Linked in, it does so for the service and --headless too: where
	// the log goes is decided here, before anything is written.
	log.SetOutput(os.Stderr)

	// The service, the headless mode and the service commands are the same
	// executable started differently; none of them opens a window.
	if handled, code := runCommandLine(os.Args[1:]); handled {
		os.Exit(code)
	}
	waitAfterUpdate(os.Args[1:])

	opts := app.Options{
		Background: hasArg(os.Args[1:], autostart.BackgroundFlag),
		TrayPNG:    trayIconOther,
		TrayICO:    trayIconWindows,
	}
	if !withWebview || wantsNativeWindow(os.Args[1:]) {
		// It returns only when the window could not start.
		log.Fatal("Error:", runNative(opts))
	}
	if err := runWebview(opts); err != nil {
		log.Fatal("Error:", err)
	}
}

func runNative(opts app.Options) error {
	translations, err := fs.Sub(locales, "frontend/src/lib/i18n")
	if err != nil {
		return err
	}
	return native.Run(opts, translations)
}
