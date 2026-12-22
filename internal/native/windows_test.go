package native

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"SyslogStudio/internal/models"

	"gioui.org/io/system"
)

// ending is what the application was told about its window's end.
type ending struct {
	tray                    bool
	hidden, quit, cancelled int
	labels                  []string
}

func (a *fakeApp) told(f func(*ending)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(&a.last)
}
func (a *fakeApp) HideToBackground() { a.told(func(e *ending) { e.hidden++ }) }
func (a *fakeApp) CancelClose()      { a.told(func(e *ending) { e.cancelled++ }) }
func (a *fakeApp) QuitApplication()  { a.told(func(e *ending) { e.quit++ }) }
func (a *fakeApp) IsTrayAvailable() (ok bool) {
	a.told(func(e *ending) { ok = e.tray })
	return ok
}
func (a *fakeApp) SetTrayLabels(show, quit string) {
	a.told(func(e *ending) { e.labels = []string{show, quit} })
}

// fakeWindow is open until it is closed. It acts, as loop does, when it is
// invalidated.
type fakeWindow struct {
	mu    sync.Mutex
	did   []system.Action
	wakes chan struct{}
}

func (w *fakeWindow) Perform(a system.Action) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.did = append(w.did, a)
}

func (w *fakeWindow) Invalidate() {
	select {
	case w.wakes <- struct{}{}:
	default:
	}
}

func (w *fakeWindow) has(a system.Action) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Contains(w.did, a)
}

// session runs ws with fake windows, handing each to the test as it opens.
type session struct {
	t      *testing.T
	ws     *windows
	opened chan *fakeWindow
	small  chan bool
	done   chan error
	idle   chan struct{}
	person chan struct{}
}

func begin(t *testing.T, hidden bool) *session {
	s := &session{t: t, ws: newWindows(), opened: make(chan *fakeWindow, 4), small: make(chan bool, 4),
		done: make(chan error, 1), idle: make(chan struct{}, 16), person: make(chan struct{})}
	go func() {
		s.done <- s.ws.run(hidden, func() { s.idle <- struct{}{} }, func(small bool) gioWindow {
			s.small <- small
			return &fakeWindow{wakes: make(chan struct{}, 1)}
		}, func(w gioWindow) error {
			fw := w.(*fakeWindow)
			s.opened <- fw
			for !fw.has(system.ActionClose) {
				select {
				case <-fw.wakes:
					s.ws.act(fw)
				case <-s.person:
					return nil
				}
			}
			if !s.ws.closes() {
				t.Error("a window closing as asked would be asked about")
			}
			return nil
		})
	}()
	return s
}

func got[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("still not: %s", what)
		panic("unreachable")
	}
}

func (s *session) running() {
	s.t.Helper()
	select {
	case <-s.done:
		s.t.Fatal("the application ended")
	case <-s.opened:
		s.t.Fatal("a window opened unasked")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestTheWindowComesAndGoes(t *testing.T) {
	s := begin(t, false)
	first := got(t, "a window", s.opened)
	s.ws.show()
	for !first.has(system.ActionRaise) {
		time.Sleep(time.Millisecond)
	}
	s.ws.hide()
	s.running()
	// What arrives meanwhile is still taken in.
	s.ws.wake()
	got(t, "the work done with no window", s.idle)
	s.ws.show()
	got(t, "the window again", s.opened)
	s.ws.quit()
	got(t, "the end", s.done)

	// Quitting from the tray ends it with no window too.
	s = begin(t, false)
	got(t, "a window", s.opened)
	s.ws.hide()
	s.running()
	s.ws.quit()
	got(t, "the end", s.done)

	// A window that ends of itself takes the application with it.
	s = begin(t, false)
	got(t, "a window", s.opened)
	s.person <- struct{}{}
	got(t, "the end", s.done)
}

func TestAHiddenStartOpensNoWindow(t *testing.T) {
	s := begin(t, true)
	s.running()
	s.ws.minimise() // No tray: the taskbar has it.
	got(t, "a window", s.opened)
	if !got(t, "its size", s.small) {
		t.Error("it opened in front")
	}
	s.ws.quit()
	got(t, "the end", s.done)
}

// Wayland raises nobody: a window behind others is opened anew, and one in
// front left alone.
func TestAWindowThatCannotRaiseIsOpenedAgain(t *testing.T) {
	s := begin(t, false)
	w := got(t, "a window", s.opened)
	s.ws.cannotRaise()
	s.ws.is(true)
	s.ws.show()
	s.running()
	s.ws.is(false)
	s.ws.show()
	again := got(t, "another window", s.opened)
	if w == again || w.has(system.ActionRaise) {
		t.Error("the same window")
	}
	s.ws.quit()
	got(t, "the end", s.done)
}

func TestClosingAsksWhatIsMeant(t *testing.T) {
	a := newFakeApp()
	a.last.tray = true
	w := open(t, a, "en", nil)
	asked := func() {
		w.u.onEvent("app:closeRequested")
		w.until("asked", func() bool { return w.shows("Close SyslogStudio") })
	}
	count := func(what string, f func(ending) bool) {
		w.until(what, func() bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return f(a.last)
		})
	}
	asked()
	w.shot("closing")
	if !w.shows("The window hides. Messages keep arriving, history keeps filling and routing keeps delivering. Open it again from the tray icon.") {
		t.Errorf("no way back is told: %q", w.texts())
	}
	w.click("Cancel")
	count("cancelled", func(e ending) bool { return e.cancelled == 1 && e.hidden+e.quit == 0 })

	asked()
	w.click("Always do this")
	w.clickLast("Keep running in the background")
	count("hidden", func(e ending) bool { return e.hidden == 1 })
	if a.pref("test-close") != string(models.CloseBackground) {
		t.Error("the choice was not kept")
	}

	// Behind a lock too, and not kept unless asked.
	a.last.tray = false
	a.SavePreference("test-close", "")
	w.u.s.locked = true
	w.u.unlock.enter(w.u)
	asked()
	if w.shows("Open it again from the tray icon.") {
		t.Error("a tray that is not there")
	}
	w.clickLast("Quit")
	count("quit", func(e ending) bool { return e.quit == 1 })
	if a.pref("test-close") != "" {
		t.Error("a choice was kept unasked")
	}
}

type fakeNotifier chan [2]string

func (n fakeNotifier) Notify(title, body string) error {
	n <- [2]string{title, body}
	return nil
}

func TestAnAlertIsSaidOnTheDesktop(t *testing.T) {
	w := open(t, newFakeApp(), "en", nil)
	n := make(fakeNotifier, 4)
	w.u.bell.start(n)
	w.u.onEvent("syslog:alerts", []models.AlertEvent{{RuleName: "SSH ]]><x>", Severity: "Error", Message: "a\x1b[31m" + strings.Repeat("é", 200)}})
	m := got(t, "a notification", n)
	if m[0] != "\u274C SSH ]] ><x>" || m[1] != "Error on unknown host\na[31m"+strings.Repeat("é", 112)+"..." {
		t.Errorf("%q", m)
	}
	w.u.bell.on.Store(false)
	w.u.onEvent("syslog:alerts", []models.AlertEvent{{RuleName: "off"}})
	w.u.bell.on.Store(true)
	w.u.onEvent("syslog:alerts", []models.AlertEvent{{RuleName: "on"}})
	if m := got(t, "a notification", n); !strings.HasSuffix(m[0], " on") {
		t.Errorf("notified though turned off: %q", m)
	}
}
