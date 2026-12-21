// Package native is SyslogStudio's window drawn by SyslogStudio itself, with
// Gio, without a webview: `SyslogStudio ui`. It runs the very application the
// webview window runs (internal/app), in the same process, and is its Desktop.
//
// It draws the window around the pages and none of them yet; they come one at
// a time, in the order design/native-ui.md gives, and the webview stays the
// window SyslogStudio opens until they have all come.
package native

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/updater"

	gioapp "gioui.org/app"
	"gioui.org/io/system"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
)

const title = "SyslogStudio"

// Run opens the window and runs the application in it until the window is
// closed or the application quits. It returns only when it could not start:
// Gio's main loop owns the main thread, which macOS requires of anything that
// draws, and the process ends from the window's own goroutine.
//
// locales holds the webview's translations, <locale>.json, which this window
// speaks too.
func Run(opts app.Options, locales fs.FS) error {
	// What a Linux desktop matches the window against its .desktop file by.
	gioapp.ID = "syslogstudio"

	a, life := app.New(opts)
	prefs, err := a.GetPreferences()
	if err != nil {
		// As the webview does: the defaults, rather than no window.
		slog.Warn("the preferences could not be read", "error", err)
	}
	tr, err := i18n.Load(locales, i18n.Choose(prefs["locale"], i18n.System()))
	if err != nil {
		return err // Embedded in the executable: this is a broken build.
	}

	w := new(gioapp.Window)
	w.Option(gioapp.Title(title), gioapp.Size(unit.Dp(1280), unit.Dp(800)),
		gioapp.MinSize(unit.Dp(900), unit.Dp(600)), gioapp.Decorated(false))
	u := newUI(a, tr, prefs, updater.GetAppVersion(), w.Invalidate)

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	go func() {
		defer close(started)
		life.Start(ctx, desktop{w: w, u: u})
		u.reload()
		go u.watchStorage(ctx.Done())
	}()
	go func() {
		err := loop(w, u)
		if err != nil {
			slog.Error("the window ended", "error", err)
		}
		// Closed while it was starting: what is half open cannot be closed
		// properly.
		<-started
		cancel()
		life.Stop()
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}()
	gioapp.Main()
	return nil
}

// loop draws the window until it is destroyed.
func loop(w *gioapp.Window, u *ui) error {
	// GNOME offers no server-side decorations, so Gio would draw a title bar
	// of its own, in Material's blue. The window draws one instead, whenever
	// the platform does not.
	var deco widget.Decorations
	platformDecorates := false

	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case gioapp.DestroyEvent:
			return e.Err
		case gioapp.ConfigEvent:
			platformDecorates = e.Config.Decorated
			deco.Maximized = e.Config.Mode == gioapp.Maximized
		case gioapp.FrameEvent:
			gtx := gioapp.NewContext(&ops, e)
			u.deco = nil
			if !platformDecorates {
				if a := deco.Update(gtx); a != 0 {
					w.Perform(a)
				}
				u.deco = &deco
			}
			u.layout(gtx)
			e.Frame(gtx.Ops)
		}
	}
}

// desktop is app.Desktop for a Gio window.
type desktop struct {
	w *gioapp.Window
	u *ui
}

var _ app.Desktop = desktop{}

// errNoDialogs is what asking for a file answers: nothing this window draws
// asks for one yet, and the system's dialogs come with the first page that
// does.
var errNoDialogs = errors.New("this window has no file dialogs yet")

func (d desktop) Emit(name string, data ...interface{}) { d.u.onEvent(name, data...) }

func (desktop) OpenFile(app.FileDialog) (string, error)      { return "", errNoDialogs }
func (desktop) OpenDirectory(app.FileDialog) (string, error) { return "", errNoDialogs }
func (desktop) SaveFile(app.FileDialog) (string, error)      { return "", errNoDialogs }

func (desktop) OpenURL(url string) { openURL(url) }

func (d desktop) Show() { d.w.Perform(system.ActionRaise) }

// Hide minimises: Gio cannot hide a window. Closing it and opening another
// over the same application is step 6 of design/native-ui.md.
func (d desktop) Hide()          { d.w.Perform(system.ActionMinimize) }
func (d desktop) ShowMinimised() { d.w.Perform(system.ActionMinimize) }
func (d desktop) Quit()          { d.w.Perform(system.ActionClose) }
