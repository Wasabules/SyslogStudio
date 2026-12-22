package app

import (
	"strconv"
	"sync"
	"time"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/tray"
)

// --- Closing the window -----------------------------------------------------
//
// A syslog receiver is a thing you want left running, so pressing the close
// button is genuinely ambiguous: it can mean "stop listening" or "get out of my
// way". So the application asks — quit, keep running in the background, or
// cancel — and remembers the answer if told to.
//
// The interception is a question the window asks before it closes
// (Lifecycle.BeforeClose), not Wails's HideWindowOnClose. That option is fixed
// at startup, before we know whether a tray icon actually
// appeared, and an application that refuses to close with no tray to quit from
// is one you have to reach for the task manager to escape.
//
// Two ways back to a hidden window, and the second exists because the first is
// not guaranteed: the tray icon, and relaunching the executable, which the
// single-instance lock turns into "reveal the one already running".

// windowState holds what the close dialog needs.
type windowState struct {
	mu sync.Mutex
	// trayReady is whether an icon actually appeared. It decides whether
	// hiding is offered as a normal option or as the fallback it becomes
	// without one.
	trayReady bool
	ctrl      *tray.Controller
	// quitting is set once a real exit is under way, so the second close
	// event the window delivers is not answered with a second dialog.
	quitting bool
}

// setTray records the outcome of the tray registration.
func (a *App) setTray(ctrl *tray.Controller, ok bool) {
	a.window.mu.Lock()
	a.window.ctrl = ctrl
	a.window.trayReady = ok
	a.window.mu.Unlock()
}

// trayController returns the live controller, or nil.
func (a *App) trayController() *tray.Controller {
	a.window.mu.Lock()
	defer a.window.mu.Unlock()
	return a.window.ctrl
}

// IsTrayAvailable tells the dialog whether a tray icon is there to come back
// from. Without one the background option still works — relaunching reveals the
// window — but the dialog says so rather than leaving the reader to find out.
func (a *App) IsTrayAvailable() bool {
	a.window.mu.Lock()
	defer a.window.mu.Unlock()
	return a.window.trayReady
}

// GetCloseAction reports what the close button currently does.
func (a *App) GetCloseAction() string {
	return string(a.prefs.LoadCloseAction())
}

// SetCloseAction records the choice, so the dialog can stop appearing. An
// unknown value is ignored by the store rather than written, which keeps
// "ask" as the state that cannot be corrupted into a silent decision.
func (a *App) SetCloseAction(action string) {
	a.prefs.SaveCloseAction(models.CloseAction(action))
}

// beforeClose runs when the window is about to close. Returning true swallows
// the close.
//
// It never decides anything itself beyond the remembered preference: when the
// answer is "ask", it hands the question to the renderer and swallows the
// close, and the renderer calls back into one of the three methods below.
func (a *App) beforeClose() bool {
	a.window.mu.Lock()
	if a.window.quitting {
		a.window.mu.Unlock()
		return false // a real quit is already under way; let it through
	}
	a.window.mu.Unlock()

	switch a.prefs.LoadCloseAction() {
	case models.CloseQuit:
		a.markQuitting()
		return false

	case models.CloseBackground:
		a.HideToBackground()
		return true

	default:
		// Ask. The renderer owns the dialog so it is the application's own
		// styling and the user's own language, rather than a native box that
		// looks like it came from somewhere else.
		a.emit("app:closeRequested")
		return true
	}
}

// markQuitting records that an exit is under way, so the close that follows is
// not intercepted a second time.
func (a *App) markQuitting() {
	a.window.mu.Lock()
	a.window.quitting = true
	a.window.mu.Unlock()
}

// QuitApplication exits for real. Called by the dialog and by the tray menu.
func (a *App) QuitApplication() {
	a.markQuitting()
	if a.desk != nil {
		a.desk.Quit()
	}
}

// HideToBackground hides the window and leaves everything running: the
// listeners keep receiving, the database keeps being written, and routing keeps
// delivering. That is the whole point of the feature.
func (a *App) HideToBackground() {
	if a.desk == nil {
		return
	}
	a.desk.Hide()
	a.refreshTrayStatus()
}

// RevealWindow brings a hidden window back. Called by the tray's Open entry and
// by the single-instance lock when the executable is launched again.
func (a *App) RevealWindow() {
	if a.desk == nil {
		return
	}
	a.desk.Show()
}

// CancelClose is what the dialog's third button calls. It exists as a binding
// rather than being handled entirely in the renderer so that closing is one
// conversation with one place that ends it.
func (a *App) CancelClose() {}

// SetTrayLabels lets the renderer translate the tray menu. Go carries no
// translations of its own, and a second catalogue would drift from the one the
// interface actually uses.
func (a *App) SetTrayLabels(show, quit string) {
	a.trayController().SetLabels(tray.Labels{Show: show, Quit: quit})
}

// trayEvery is how often the tray's read-out counts the messages again: often
// enough to be believed by whoever opens the menu, and next to nothing to ask.
const trayEvery = 15 * time.Second

func (a *App) watchTray(done <-chan struct{}) {
	t := time.NewTicker(trayEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			a.refreshTrayStatus()
		}
	}
}

// refreshTrayStatus rewrites the read-out line with what someone who cannot see
// the window would want to know.
func (a *App) refreshTrayStatus() {
	ctrl := a.trayController()
	if ctrl == nil || a.Backend == nil {
		return
	}
	status := a.GetServerStatus()
	stats := a.GetStats()

	var listeners []string
	if status.UDPRunning {
		listeners = append(listeners, "UDP:"+strconv.Itoa(status.Config.UDPPort))
	}
	if status.TCPRunning {
		listeners = append(listeners, "TCP:"+strconv.Itoa(status.Config.TCPPort))
	}
	if status.TLSRunning {
		listeners = append(listeners, "TLS:"+strconv.Itoa(status.Config.TLSPort))
	}
	ctrl.SetStatus(tray.StatusLine(status.Running, listeners, stats.TotalMessages))
}
