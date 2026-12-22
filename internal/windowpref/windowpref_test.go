package windowpref

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestTheChoiceIsKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	if got := Load(dir); got != (Choice{Window: Native}) {
		t.Errorf("a new installation opens %+v", got)
	}
	for _, c := range []Choice{{Window: WebView}, {Window: Native, Welcomed: true}} {
		if err := Save(dir, c); err != nil {
			t.Fatal(err)
		}
		if got := Load(dir); got != c {
			t.Errorf("saved %+v, read %+v", c, got)
		}
		if err := Settle(dir); err != nil || Load(dir) != c {
			t.Errorf("settling replaced %+v: %v", c, err)
		}
	}
	if Save(dir, Choice{Window: "electron"}) == nil {
		t.Error("a window nobody knows was saved")
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("%d files left", len(files))
	}
}

func TestABrokenChoiceOpensTheNativeWindow(t *testing.T) {
	for _, raw := range []string{"", "{", `["webview"]`, `{"window":"electron"}`} {
		dir := t.TempDir()
		write(t, path(dir), raw)
		if got := Load(dir); got.Window != Native {
			t.Errorf("%q opens %q", raw, got.Window)
		}
	}
}

func TestAnUpdateOpensTheClassicWindowOnce(t *testing.T) {
	dir := t.TempDir()
	if ClassicFirst(dir) {
		t.Error("a new installation has nothing to hand over")
	}
	write(t, filepath.Join(dir, "logs.db"), "x")
	if !ClassicFirst(dir) {
		t.Error("what localStorage held would be lost")
	}
	if err := Settle(dir); err != nil {
		t.Fatal(err)
	}
	if ClassicFirst(dir) || Load(dir) != (Choice{Window: Native}) {
		t.Errorf("the classic window would open every time, or the native one say nothing: %+v", Load(dir))
	}
	if dir := t.TempDir(); Settle(dir) != nil || !Load(dir).Welcomed {
		t.Error("a new installation is told of a change it never saw")
	}

	dir = t.TempDir()
	write(t, filepath.Join(dir, "config.json"), "{}")
	write(t, filepath.Join(dir, "interface", "theme.pref"), "light")
	if ClassicFirst(dir) {
		t.Error("it was handed over already")
	}
}
