package webview

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"time"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/windowpref"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// What the classic window kept in its webview's localStorage up to 1.11 is
// read by a webview nobody sees, so that the first start after an update opens
// the native window at once, as the person had set the classic one up.
//
// In a process of its own: Wails's event loop and Gio's are not made to follow
// one another in one program, and a webview that hangs can be ended.

// HandOverArg starts the executable as that process. It is no command for a
// person, and the usage does not name it.
const HandOverArg = "hand-over-preferences"

// handOverLimit is how long the webview is given. It takes a second or two; a
// person is waiting for a window meanwhile.
const handOverLimit = 12 * time.Second

//go:embed handover
var handOverPage embed.FS

// HandOver has the preferences of the classic window kept in dir, where the
// native one reads them, and returns once they are.
func HandOver(dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), handOverLimit+3*time.Second)
	defer cancel()
	err = exec.CommandContext(ctx, exe, HandOverArg).Run()
	// How it ended says little: macOS ends a process that quits without
	// returning to it. What it settled last says that all was read.
	if windowpref.Settled(dir) {
		return nil
	}
	return errors.Join(errors.New("the classic window's preferences were not read"), err)
}

// Handover is what the page is given to call, in place of the application.
type Handover struct {
	dir string
	ctx context.Context
	err error
}

// Keys are the preferences there are.
func (h *Handover) Keys() []string { return app.PreferenceKeys() }

// Take keeps what the page found.
func (h *Handover) Take(held map[string]string) { h.end(app.TakePreferences(h.dir, held)) }

// Fail is the page unable to read them.
func (h *Handover) Fail(why string) { h.end(errors.New(why)) }

func (h *Handover) end(err error) {
	h.err = err
	runtime.Quit(h.ctx)
}

// RunHandOver is the process HandOver starts.
func RunHandOver(dir string) error {
	time.AfterFunc(handOverLimit, func() { os.Exit(1) })
	page, err := fs.Sub(handOverPage, "handover")
	if err != nil {
		return err
	}
	h := &Handover{dir: dir}
	err = wails.Run(&options.App{
		Title:       "SyslogStudio",
		StartHidden: true,
		AssetServer: &assetserver.Options{Assets: page},
		// localStorage belongs to a folder and an origin: the classic
		// window's own.
		Windows:   &windows.Options{WebviewUserDataPath: userDataPath()},
		OnStartup: func(ctx context.Context) { h.ctx = ctx },
		Bind:      []interface{}{h},
	})
	return errors.Join(err, h.err)
}
