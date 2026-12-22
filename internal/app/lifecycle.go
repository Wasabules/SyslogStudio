package app

import (
	"context"
	"runtime"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/tray"
	"SyslogStudio/internal/windowpref"
)

// Options is what package main hands over: how the application was started,
// and the files embedded in the binary. They are embedded there because
// //go:embed cannot reach above the directory of the file it sits in, and
// build/ is at the root.
type Options struct {
	// Background is a start at sign-in: hidden in the tray, not a window in
	// the person's face at every login.
	Background bool
	// TrayPNG and TrayICO are the tray icon: Windows wants an .ico, everything
	// else takes the PNG.
	TrayPNG, TrayICO []byte
	// Window is the window that runs the application, and Webview whether this
	// build carries the classic one at all.
	Window  windowpref.Window
	Webview bool
}

// New makes the application, and the Lifecycle the window running it drives
// it through.
//
// Two values, on purpose. Every EXPORTED method of App is bound to the
// renderer, so App cannot carry its own lifecycle as methods a window in
// another package could call: a renderer able to call them is a page able to
// end the receiver. Lifecycle is never bound.
func New(opts Options) (*App, *Lifecycle) {
	a := NewApp()
	a.bg.launched = opts.Background
	a.drawn = drawnBy{running: opts.Window, webview: opts.Webview}
	icon := opts.TrayPNG
	if runtime.GOOS == "windows" {
		icon = opts.TrayICO
	}
	return a, &Lifecycle{a: a, trayIcon: icon, started: make(chan struct{}), release: func() {}, agents: a.answerer(), stopAgents: func() {}}
}

// Lifecycle is the application as the window running it sees it: started in
// it, asked what a close means, stopped.
type Lifecycle struct {
	a        *App
	trayIcon []byte
	// started is closed once the application has a window to show.
	started chan struct{}
	release func()
	// agents answers AI agents, until stopAgents.
	agents     *agent.Answerer
	stopAgents func()
}

// Claim makes this process the one with a window on the data directory. When
// it answers false another one is, and was asked to show it: there is nothing
// left to do but end.
func (l *Lifecycle) Claim() (first bool) {
	l.release, first = claimWindow(l.a.prefs.Dir(), l.StartHidden(), claimPatience, func() {
		go func() {
			<-l.started
			l.SecondInstance()
		}()
	})
	return first
}

// StartHidden says whether the window should open hidden. If no tray icon
// appears, Start shows it anyway rather than leaving a process nobody can
// reach.
func (l *Lifecycle) StartHidden() bool {
	l.a.bg.mu.Lock()
	defer l.a.bg.mu.Unlock()
	return l.a.bg.launched
}

// Start runs the application in the window desk. ctx is the application's for
// as long as it runs.
func (l *Lifecycle) Start(ctx context.Context, desk Desktop) {
	l.a.startup(ctx, desk)
	l.stopAgents = l.answerAgents()
	close(l.started)

	// Started after startup so the callbacks have a window to act on, and so a
	// desktop with no tray host delays nothing the person can see: Start gives
	// up after its own timeout and reports that no icon appeared.
	ctrl, ok := tray.Start(tray.Options{
		Icon:    l.trayIcon,
		Tooltip: "SyslogStudio",
		Labels:  tray.DefaultLabels(),
		OnShow:  l.a.RevealWindow,
		OnQuit:  l.a.QuitApplication,
	})
	l.a.setTray(ctrl, ok)
	l.a.refreshTrayStatus()
	l.a.afterStartup(ok)
	if ok {
		go l.a.watchTray(ctx.Done())
	}
}

// BeforeClose is asked when the window is about to close, and answers whether
// to keep it from closing.
func (l *Lifecycle) BeforeClose() bool { return l.a.beforeClose() }

// SecondInstance is a second launch of the application, which shows the first
// one's window: relaunching is the second way back to a hidden window, and the
// one that still works on a desktop with no usable tray.
func (l *Lifecycle) SecondInstance() { l.a.RevealWindow() }

// Stop ends the application: the tray first, so the icon goes away promptly
// rather than lingering while the database is flushed.
func (l *Lifecycle) Stop() {
	l.stopAgents()
	l.a.trayController().Stop()
	l.a.shutdown()
	l.release() // Last: a launch meanwhile waits for the database to be closed.
}
