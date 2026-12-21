package app

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/storage"
)

// fakeDesktop is a window that records what it was asked.
type fakeDesktop struct {
	mu    sync.Mutex
	calls []string
	// save is what the save dialog answers; "" is a dialog dismissed.
	save string
}

func (d *fakeDesktop) did(what string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, what)
}

func (d *fakeDesktop) has(what string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.calls {
		if c == what {
			return true
		}
	}
	return false
}

func (d *fakeDesktop) Emit(name string, _ ...interface{})       { d.did("emit " + name) }
func (d *fakeDesktop) OpenFile(FileDialog) (string, error)      { return "", nil }
func (d *fakeDesktop) OpenDirectory(FileDialog) (string, error) { return "", nil }
func (d *fakeDesktop) SaveFile(FileDialog) (string, error)      { return d.save, nil }
func (d *fakeDesktop) OpenURL(url string)                       { d.did("open " + url) }
func (d *fakeDesktop) Show()                                    { d.did("show") }
func (d *fakeDesktop) Hide()                                    { d.did("hide") }
func (d *fakeDesktop) ShowMinimised()                           { d.did("minimise") }
func (d *fakeDesktop) Quit()                                    { d.did("quit") }

func withDesktop(t *testing.T, d Desktop) *App {
	t.Helper()
	a := newAppIn(storage.NewConfigStoreAt(t.TempDir()))
	a.desk = d
	return a
}

func TestClosingAsksHidesOrQuits(t *testing.T) {
	d := &fakeDesktop{}
	a := withDesktop(t, d)

	a.prefs.SaveCloseAction(models.CloseAsk)
	if !a.beforeClose() || !d.has("emit app:closeRequested") {
		t.Errorf("asking: %v", d.calls)
	}
	a.prefs.SaveCloseAction(models.CloseBackground)
	if !a.beforeClose() || !d.has("hide") {
		t.Errorf("closing to the background: %v", d.calls)
	}
	a.prefs.SaveCloseAction(models.CloseQuit)
	if a.beforeClose() {
		t.Error("quitting kept the window from closing")
	}
}

// A hidden start with no tray icon would be a process nobody can find.
func TestAHiddenStartWithNoTrayIsShownMinimised(t *testing.T) {
	d := &fakeDesktop{}
	a := withDesktop(t, d)
	a.bg.launched = true
	a.afterStartup(false)
	if !d.has("minimise") {
		t.Errorf("the window was left hidden: %v", d.calls)
	}

	d = &fakeDesktop{}
	a = withDesktop(t, d)
	a.bg.launched = true
	a.afterStartup(true)
	if len(d.calls) != 0 {
		t.Errorf("with a tray, a hidden start touched the window: %v", d.calls)
	}
}

func TestOnlyWebAddressesReachTheBrowser(t *testing.T) {
	d := &fakeDesktop{}
	a := withDesktop(t, d)
	for _, url := range []string{"file:///etc/passwd", "javascript:alert(1)", "syslog:x"} {
		a.OpenURL(url)
	}
	if len(d.calls) != 0 {
		t.Errorf("opened %v", d.calls)
	}
	a.OpenURL("https://example.invalid/")
	if !d.has("open https://example.invalid/") {
		t.Error("a web address was not opened")
	}
}

func TestAnExportGoesWhereTheDialogSaysAndNowhereWhenDismissed(t *testing.T) {
	msgs := []models.SyslogMessage{{ID: "1", Message: "hello"}}
	d := &fakeDesktop{}
	a := withDesktop(t, d)
	if path, err := a.ExportMessages(msgs, "txt", "UTC"); path != "" || err != nil {
		t.Errorf("dismissed: %q, %v", path, err)
	}
	d.save = filepath.Join(t.TempDir(), "out.txt")
	path, err := a.ExportMessages(msgs, "txt", "UTC")
	if err != nil || path != d.save {
		t.Fatalf("saved: %q, %v", path, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Errorf("nothing written: %v", err)
	}
}

// Without a window, what needs one says so rather than panicking: the
// application's own tests run this way.
func TestWithNoWindow(t *testing.T) {
	a := newAppIn(storage.NewConfigStoreAt(t.TempDir()))
	if _, err := a.SelectLogFile(); !errors.Is(err, errNoWindow) {
		t.Errorf("SelectLogFile: %v", err)
	}
	a.emit("anything")
	a.OpenURL("https://example.invalid/")
	a.RevealWindow()
	a.HideToBackground()
}
