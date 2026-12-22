// Package webview is the window drawn by a webview: the Svelte interface in
// frontend/, in a window Wails opens. It is the one package below the root
// that may depend on Wails (internal/layering holds it to that), so that the
// interface can be replaced without the application noticing.
package webview

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"SyslogStudio/internal/app"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

// Options is what package main hands over.
type Options struct {
	// App is what the application itself is given.
	App app.Options
	// Assets is the built interface (frontend/dist).
	Assets fs.FS
	// Tool says one of Wails's tools runs this, to write the bindings or to
	// work on the frontend, which must leave the person's own SyslogStudio
	// alone.
	Tool bool
}

// Run starts SyslogStudio in its webview window and returns once it has
// exited.
//
// What is bound to the renderer is App and nothing else: the lifecycle goes
// through the Lifecycle New returns, which Wails never sees.
func Run(opts Options) error {
	a, life := app.New(opts.App)
	// Before Wails's own lock, which knows only windows of its own kind: this
	// one finds the native window too.
	if !opts.Tool && !life.Claim() {
		return nil
	}

	return wails.Run(&options.App{
		StartHidden: life.StartHidden(),
		Title:       "SyslogStudio",
		Width:       1280,
		Height:      800,
		MinWidth:    900,
		MinHeight:   600,
		AssetServer: &assetserver.Options{
			Assets: opts.Assets,
		},
		BackgroundColour: &options.RGBA{R: 27, G: 38, B: 54, A: 1},
		Windows: &windows.Options{
			WebviewUserDataPath: userDataPath(),
		},
		// Dropping a file on the window is the gesture the import dialog was
		// missing: the feature reads a file off disk, and until now the only
		// way to name one was a dialog three clicks away.
		DragAndDrop: &options.DragAndDrop{
			EnableFileDrop: true,
		},
		OnStartup:  func(ctx context.Context) { life.Start(ctx, desktop{ctx}) },
		OnShutdown: func(context.Context) { life.Stop() },
		// HideWindowOnClose is deliberately NOT set. It is fixed here, before
		// we know whether a tray icon actually appeared, and an application
		// that refuses to close with no tray to quit from is one you escape
		// with the task manager. BeforeClose makes the same decision later,
		// when the answer is known — and asks the user rather than assuming.
		OnBeforeClose: func(context.Context) bool { return life.BeforeClose() },
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "com.wasabules.syslogstudio",
			// It also stops a second instance fighting the first for port 514.
			OnSecondInstanceLaunch: func(options.SecondInstanceData) { life.SecondInstance() },
		},
		Bind: []interface{}{
			a,
		},
	})
}

// userDataPath is where WebView2 keeps its data (localStorage: theme,
// locale): a stable per-user directory rather than the temp dir, which OS temp
// cleaners (Disk Cleanup, Storage Sense) periodically wipe — silently
// resetting the user's prefs.
func userDataPath() string {
	if cacheDir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(cacheDir, "SyslogStudio", "WebView2")
	}
	return filepath.Join(os.TempDir(), "SyslogStudio")
}
