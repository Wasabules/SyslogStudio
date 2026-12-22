package app

import (
	"errors"
	"net/url"
	"testing"

	"SyslogStudio/internal/windowpref"
)

func TestTheWindowIsChosenForTheNextStart(t *testing.T) {
	desk := &fakeDesktop{}
	a := withDesktop(t, desk)
	a.drawn = drawnBy{running: windowpref.WebView, webview: true}
	if c := a.GetInterface(); c.Window != "native" || c.Running != "webview" || c.Welcomed {
		t.Errorf("at first: %+v", c)
	}
	if err := a.SetInterfaceWelcomed(); err != nil {
		t.Fatal(err)
	}
	if err := a.SetInterface("webview"); err != nil {
		t.Fatal(err)
	}
	if c := a.GetInterface(); c.Window != "webview" || !c.Welcomed {
		t.Errorf("chosen: %+v", c)
	}
	if a.SetInterface("electron") == nil {
		t.Error("a window nobody knows was chosen")
	}

	// One that could not start again leaves this one running.
	a.drawn.restart = func() error { return errors.New("no") }
	if a.RestartInterface() == nil || desk.has("quit") {
		t.Error("it quit with nothing to follow it")
	}
	started := 0
	a.drawn.restart = func() error { started++; return nil }
	if err := a.RestartInterface(); err != nil || started != 1 || !desk.has("quit") {
		t.Errorf("restarted: %v, %d copies", err, started)
	}

	// A build without the classic window offers it no more, whatever was kept.
	a.drawn.webview = false
	if c := a.GetInterface(); c.Window != "native" || a.SetInterface("webview") == nil {
		t.Errorf("a window this build does not have: %+v", c)
	}
}

func TestAReportSaysTheVersionAndTheSystemAlone(t *testing.T) {
	u, err := url.Parse(reportURL("v1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if len(q) != 3 || q.Get("version") != "v1.2.3" || q.Get("os") == "" || q.Get("template") != "native-window.yml" {
		t.Errorf("%v", q)
	}
}
