package main

import (
	"embed"
	"io/fs"
	"log"
	"log/slog"
	"os"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/autostart"
	"SyslogStudio/internal/native"
	"SyslogStudio/internal/screenreader"
	"SyslogStudio/internal/storage"
	"SyslogStudio/internal/windowpref"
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
	dir := storage.NewConfigStore().Dir()
	if hasArg(os.Args[1:], handOverArg) {
		if err := runHandOver(dir); err != nil {
			log.Fatal("Error:", err)
		}
		return
	}
	waitAfterUpdate(os.Args[1:])

	opts := app.Options{
		Background: hasArg(os.Args[1:], autostart.BackgroundFlag),
		TrayPNG:    trayIconOther,
		TrayICO:    trayIconWindows,
	}
	opts.Webview = withWebview
	opts.Window = windowToOpen(os.Args[1:], dir, withWebview, webviewOnly, screenreader.Active)
	if !webviewOnly && dir != "" && !inUse(dir) {
		if opts.Window == windowpref.Native && withWebview && windowpref.Unread(dir) {
			slog.Info("reading the preferences the classic window kept")
			if err := handOver(dir); err != nil {
				// Opened once itself, that window hands them over too.
				slog.Warn("opening the classic window this time", "error", err)
				opts.Window = windowpref.WebView
			}
		}
		// From here on the installation has a choice of window, made or not.
		if err := windowpref.Settle(dir); err != nil {
			slog.Warn("the choice of window was not kept", "error", err)
		}
	}
	if opts.Window == windowpref.Native {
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
