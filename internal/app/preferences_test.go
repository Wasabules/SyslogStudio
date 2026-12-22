package app

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"SyslogStudio/internal/storage"
	"SyslogStudio/internal/windowpref"
)

func TestPreferencesAreKeptAndReadBack(t *testing.T) {
	dir := t.TempDir()
	a := newAppIn(storage.NewConfigStoreAt(dir))
	if got, err := a.GetPreferences(); err != nil || len(got) != 0 {
		t.Fatalf("a first run holds %v, %v", got, err)
	}
	for _, kv := range [][2]string{{"theme", "dark"}, {"saved-filters", `[{"name":"é"}]`}, {"theme", "light"}} {
		if err := a.SavePreference(kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"theme": "light", "saved-filters": `[{"name":"é"}]`}
	// Read by another App: what counts is what the next start finds.
	got, err := newAppIn(storage.NewConfigStoreAt(dir)).GetPreferences()
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("read back %v, %v", got, err)
	}
}

// A key names a file, so one outside the list — a path above all — is refused,
// and a file nobody listed is never handed to the renderer.
func TestOnlyListedPreferencesAreKept(t *testing.T) {
	dir := t.TempDir()
	a := newAppIn(storage.NewConfigStoreAt(dir))
	for _, key := range []string{"", "../config", "theme/../../config", "Theme", "other"} {
		if err := a.SavePreference(key, "x"); err == nil {
			t.Errorf("%q was written", key)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a refused key left %v", entries)
	}
	if err := a.SavePreference("theme", "dark"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "interface", "other.pref"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := a.GetPreferences(); err != nil || len(got) != 1 {
		t.Errorf("read %v, %v", got, err)
	}
}

func TestAPreferenceIsBounded(t *testing.T) {
	dir := t.TempDir()
	a := newAppIn(storage.NewConfigStoreAt(dir))
	big := strings.Repeat("x", maxPreferenceBytes+1)
	if err := a.SavePreference("saved-filters", big); err == nil {
		t.Error("a preference past the bound was written")
	}
	if err := a.SavePreference("saved-filters", big[1:]); err != nil {
		t.Errorf("one at the bound was refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "interface", "theme.pref"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.GetPreferences(); err == nil {
		t.Error("a file past the bound was read")
	}
}

// Dragging a column writes many times a second, from as many goroutines as
// Wails likes: each file must hold one whole value whatever the order.
func TestPreferencesWrittenAtOnce(t *testing.T) {
	a := newAppIn(storage.NewConfigStoreAt(t.TempDir()))
	values := []string{strings.Repeat("a", 5000), strings.Repeat("b", 100)}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := a.SavePreference("columns", values[i%2]); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := a.GetPreferences()
	if err != nil || (got["columns"] != values[0] && got["columns"] != values[1]) {
		t.Errorf("kept %d bytes, %v", len(got["columns"]), err)
	}
}

func TestPreferencesWithNoConfigurationDirectory(t *testing.T) {
	a := newAppIn(storage.NewConfigStoreAt(""))
	if _, err := a.GetPreferences(); err == nil {
		t.Error("read from nowhere")
	}
	if err := a.SavePreference("theme", "dark"); err == nil {
		t.Error("wrote to the working directory")
	}
}

// What the classic window held is taken once, without replacing what Go has,
// and only what is a preference.
func TestTheClassicWindowsPreferencesAreTaken(t *testing.T) {
	dir := t.TempDir()
	a := newAppIn(storage.NewConfigStoreAt(dir))
	if err := a.SavePreference("theme", "dark"); err != nil {
		t.Fatal(err)
	}
	held := map[string]string{"theme": "light", "locale": "fr", "../config": "x", "columns": strings.Repeat("x", maxPreferenceBytes+1)}
	if err := TakePreferences(dir, held); err != nil {
		t.Fatal(err)
	}
	got, err := a.GetPreferences()
	if want := map[string]string{"theme": "dark", "locale": "fr"}; err != nil || !maps.Equal(got, want) {
		t.Errorf("kept %v, %v", got, err)
	}
	if !windowpref.Settled(dir) {
		t.Error("the next start would read them again")
	}
}
