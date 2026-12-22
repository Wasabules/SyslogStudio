package app

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"

	"SyslogStudio/internal/updater"
	"SyslogStudio/internal/windowpref"
)

// InterfaceChoice is which window SyslogStudio opens, as Settings > General
// shows it in both.
type InterfaceChoice struct {
	// Window is what the next start opens, and Running what this process
	// draws: "native" or "webview".
	Window  string `json:"window"`
	Running string `json:"running"`
	// Webview says whether this build carries the classic window at all.
	Webview bool `json:"webview"`
	// Welcomed says the native window has introduced itself.
	Welcomed bool `json:"welcomed"`
	// Report is where a problem with the native window is reported.
	Report string `json:"report"`
}

// GetInterface says which window opens at the next start, and which runs.
func (a *App) GetInterface() InterfaceChoice {
	c := windowpref.Load(a.prefs.Dir())
	if !a.drawn.webview {
		c.Window = windowpref.Native
	}
	return InterfaceChoice{
		Window: string(c.Window), Running: string(a.drawn.running), Webview: a.drawn.webview,
		Welcomed: c.Welcomed, Report: reportURL(updater.GetAppVersion()),
	}
}

// SetInterface chooses the window the next start opens. It takes effect then,
// or at once through RestartInterface.
func (a *App) SetInterface(window string) error {
	if windowpref.Window(window) == windowpref.WebView && !a.drawn.webview {
		return errors.New("this build carries the native interface alone")
	}
	c := windowpref.Load(a.prefs.Dir())
	c.Window = windowpref.Window(window)
	return windowpref.Save(a.prefs.Dir(), c)
}

// SetInterfaceWelcomed records that the native window has introduced itself.
func (a *App) SetInterfaceWelcomed() error {
	c := windowpref.Load(a.prefs.Dir())
	c.Welcomed = true
	return windowpref.Save(a.prefs.Dir(), c)
}

// RestartInterface starts SyslogStudio again in the window chosen, and quits
// this one: the copy it starts waits for this process to end, since there is
// one window per data directory.
func (a *App) RestartInterface() error {
	restart := a.drawn.restart
	if restart == nil {
		restart = startAfterThisOne
	}
	if err := restart(); err != nil {
		return fmt.Errorf("starting SyslogStudio again: %w", err)
	}
	a.QuitApplication()
	return nil
}

// drawnBy is which window runs the application.
type drawnBy struct {
	running windowpref.Window
	webview bool
	// restart starts the copy that follows this one; a test replaces it.
	restart func() error
}

func startAfterThisOne() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, updater.AfterUpdateFlag, strconv.Itoa(os.Getpid()))
	if err := cmd.Start(); err != nil {
		return err
	}
	// Not waited for: it outlives this process.
	return cmd.Process.Release()
}

// reportURL is the issue form for the native window, its version and system
// filled in: what a person reporting is asked first, and the two things they
// are least likely to know. Nothing else of the machine goes in it.
func reportURL(version string) string {
	q := url.Values{}
	q.Set("template", "native-window.yml")
	q.Set("version", version)
	q.Set("os", runtime.GOOS+"/"+runtime.GOARCH)
	return "https://github.com/Wasabules/SyslogStudio/issues/new?" + q.Encode()
}
