// Package native is SyslogStudio's window drawn by SyslogStudio itself, with
// Gio, without a webview: `SyslogStudio ui`. It runs the very application the
// webview window runs (internal/app), in the same process, and is its Desktop.
//
// Every page the webview has is here (design/native-ui.md): the log, the
// statistics, the alerts, routing, the simulator, and the settings.
package native

import (
	"context"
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

const appName = "SyslogStudio"

// windowID is what a Linux desktop matches the window, and its notifications,
// against its .desktop file by.
const windowID = "syslogstudio"

// Run opens the window and runs the application in it until the application
// quits, which closing the window may or may not mean (Lifecycle.BeforeClose). It returns only when it could not start:
// Gio's main loop owns the main thread, which macOS requires of anything that
// draws, and the process ends from the window's own goroutine.
//
// locales holds the webview's translations, <locale>.json, which this window
// speaks too.
func Run(opts app.Options, locales fs.FS) error {
	gioapp.ID = windowID

	a, life := app.New(opts)
	if !life.Claim() {
		os.Exit(0) // The window there is was shown instead.
	}
	prefs, err := a.GetPreferences()
	if err != nil {
		// As the webview does: the defaults, rather than no window.
		slog.Warn("the preferences could not be read", "error", err)
	}
	tr, err := i18n.Load(locales, i18n.Choose(prefs["locale"], i18n.System()))
	if err != nil {
		return err // Embedded in the executable: this is a broken build.
	}

	ws := newWindows()
	show := ws.show
	activateWindow.Store(&show)
	u := newUI(a, tr, prefs, updater.GetAppVersion(), ws.wake)
	u.agents = life
	u.speak = func(locale string) (*i18n.Catalog, error) { return i18n.Load(locales, locale) }
	u.bell.start(systemNotifier(opts.TrayPNG))

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	go func() {
		defer close(started)
		life.Start(ctx, desktop{ws: ws, u: u})
		u.nameTray()
		u.reload(false)
		go u.watchStorage(ctx.Done())
	}()
	// closing is the person closing the window: whether that ends the
	// application is for it to say, and it may have to ask them.
	closing := func() (stay bool) {
		select {
		case <-started:
		default:
			return false // It cannot be asked yet.
		}
		go func() {
			if !life.BeforeClose() {
				ws.quit()
			}
		}()
		return true
	}
	look := &shape{width: 1280, height: 800}
	go func() {
		err := ws.run(life.StartHidden(), u.work,
			func(small bool) gioWindow { return look.open(small) },
			func(w gioWindow) error { return loop(w.(*gioapp.Window), u, ws, look, closing) })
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

// shape is how large the window was, which the next one opens as.
type shape struct {
	width, height unit.Dp
	maximised     bool
}

func (s *shape) open(small bool) *gioapp.Window {
	w := new(gioapp.Window)
	w.Option(gioapp.Title(appName), gioapp.Size(s.width, s.height),
		gioapp.MinSize(unit.Dp(900), unit.Dp(600)), gioapp.Decorated(false))
	switch {
	case small:
		w.Option(gioapp.Minimized.Option())
	case s.maximised:
		w.Option(gioapp.Maximized.Option())
	}
	return w
}

// loop draws the window until it is destroyed.
func loop(w *gioapp.Window, u *ui, ws *windows, look *shape, closing func() (stay bool)) error {
	// GNOME offers no server-side decorations, so Gio would draw a title bar
	// of its own, in Material's blue. The window draws one instead, whenever
	// the platform does not.
	var deco widget.Decorations
	platformDecorates := false
	mode := gioapp.Windowed

	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case gioapp.DestroyEvent:
			return e.Err
		case *gioapp.ClosingEvent:
			if !ws.closes() && closing() {
				e.Abort()
			}
		case gioapp.ViewEvent:
			takeView(e)
			if e.Valid() && !raisable(e) {
				ws.cannotRaise()
			}
		case gioapp.ConfigEvent:
			ws.is(e.Config.Focused)
			platformDecorates, mode = e.Config.Decorated, e.Config.Mode
			deco.Maximized = mode == gioapp.Maximized
			if mode != gioapp.Minimized {
				look.maximised = deco.Maximized
			}
		case gioapp.FrameEvent:
			if mode == gioapp.Windowed {
				look.width, look.height = e.Metric.PxToDp(e.Size.X), e.Metric.PxToDp(e.Size.Y)
			}
			gtx := gioapp.NewContext(&ops, e)
			u.deco = nil
			if !platformDecorates {
				a := deco.Update(gtx)
				if a&system.ActionClose != 0 {
					// Asked here rather than through the window: on X11 Gio
					// lets go of the input method before it asks whether to
					// close, and a window that stays would type without it.
					a &^= system.ActionClose
					if !closing() {
						ws.quit()
					}
				}
				if a != 0 {
					w.Perform(a)
				}
				u.deco = &deco
			}
			u.layout(gtx)
			e.Frame(gtx.Ops)
		default:
			// Woken: a window minimised on Wayland draws no frame, and what it
			// is given to do would pile up until it did.
			u.work()
		}
		ws.act(w)
	}
}

// desktop is app.Desktop for a Gio window.
type desktop struct {
	ws *windows
	u  *ui
}

var _ app.Desktop = desktop{}

func (d desktop) Emit(name string, data ...interface{}) { d.u.onEvent(name, data...) }

func (desktop) OpenFile(d app.FileDialog) (string, error) { return chooseFile(choiceOf(d)) }

func (desktop) OpenDirectory(d app.FileDialog) (string, error) {
	c := choiceOf(d)
	c.directory = true
	return chooseFile(c)
}

func (desktop) SaveFile(d app.FileDialog) (string, error) {
	c := choiceOf(d)
	c.save = true
	return chooseFile(c)
}

func (desktop) OpenURL(url string) { openURL(url) }

func (d desktop) Show()          { d.ws.show() }
func (d desktop) Hide()          { d.ws.hide() }
func (d desktop) ShowMinimised() { d.ws.minimise() }
func (d desktop) Quit()          { d.ws.quit() }
