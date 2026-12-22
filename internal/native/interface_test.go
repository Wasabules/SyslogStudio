package native

import (
	"testing"

	"SyslogStudio/internal/app"
)

func (a *fakeApp) GetInterface() app.InterfaceChoice {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.window
}

func (a *fakeApp) choose(f func(*app.InterfaceChoice)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(&a.window)
	return nil
}

func (a *fakeApp) SetInterface(w string) error {
	return a.choose(func(c *app.InterfaceChoice) { c.Window = w })
}

func (a *fakeApp) SetInterfaceWelcomed() error {
	return a.choose(func(c *app.InterfaceChoice) { c.Welcomed = true })
}

func (a *fakeApp) RestartInterface() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.restarted++
	return nil
}

func (a *fakeApp) restarts() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.restarted
}

func TestTheWindowIsIntroducedOnce(t *testing.T) {
	a := newFakeApp()
	a.window.Welcomed = false
	w := open(t, a, "en", nil)
	w.until("introduced", func() bool { return w.shows("SyslogStudio has a new interface") })
	w.shot("welcome")
	w.click("Continue")
	w.until("read", func() bool { return a.GetInterface().Welcomed && !w.shows("SyslogStudio has a new interface") })
	w.u.reload(false)
	w.frame()
	if w.shows("SyslogStudio has a new interface") || a.restarts() != 0 {
		t.Error("introduced twice")
	}

	a = newFakeApp()
	a.window.Welcomed = false
	w = open(t, a, "fr", nil)
	w.until("introduced", func() bool { return w.shows("Utiliser l'interface classique") })
	w.click("Utiliser l'interface classique")
	w.until("restarted", func() bool { return a.restarts() == 1 })
	if c := a.GetInterface(); c.Window != "webview" || !c.Welcomed {
		t.Errorf("%+v", c)
	}
}

func TestTheOtherWindowIsAChoiceInTheSettings(t *testing.T) {
	a := newFakeApp()
	w := settings(t, a, nil, "General")
	p := &w.u.settings.general
	w.until("read", func() bool { return p.window.is.Webview })
	if w.shows("Restart now") {
		t.Error("a restart for nothing")
	}
	w.chosen(&p.f, "window", 1)
	w.until("chosen", func() bool { return a.GetInterface().Window == "webview" && p.window.is.Window == "webview" })
	w.u.settings.lists[tabGeneral].ScrollTo(100)
	w.frame()
	w.frame()
	w.shot("interface")
	w.click("Restart now")
	w.until("restarted", func() bool { return a.restarts() == 1 })
}
