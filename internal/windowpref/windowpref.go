// Package windowpref is which window SyslogStudio opens: the one it draws
// itself, or the classic one in a webview, as chosen in Settings > General.
//
// It is read before anything of the application exists, since the two windows
// are two ways of running the executable (design/native-ui.md). A file of its
// own rather than a field of config.json, which the engine writes whole.
package windowpref

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const fileName = "window.json"

// Window is a window the application can open.
type Window string

const (
	// Native is the window SyslogStudio draws itself, with Gio: the default.
	Native Window = "native"
	// WebView is the classic window, kept for whoever meets a problem in the
	// native one until it is fixed.
	WebView Window = "webview"
)

func (w Window) Valid() bool { return w == Native || w == WebView }

// Choice is what the file holds.
type Choice struct {
	Window Window `json:"window"`
	// Welcomed says the native window has said once what it is, where the
	// classic one is and how to report a problem.
	Welcomed bool `json:"welcomed,omitempty"`
}

func path(dir string) string { return filepath.Join(dir, fileName) }

// Load reads the choice. A file that is absent, unreadable or names no window
// is the default: a broken preference must not keep the application from
// opening.
func Load(dir string) Choice {
	c := Choice{}
	if raw, err := os.ReadFile(path(dir)); err == nil {
		if json.Unmarshal(raw, &c) != nil {
			c = Choice{}
		}
	}
	if !c.Window.Valid() {
		c.Window = Native
	}
	return c
}

// Save writes the choice, through a temporary file renamed over the old one,
// so that a start reading it meanwhile reads one or the other whole.
func Save(dir string, c Choice) error {
	if dir == "" {
		return errors.New("there is no configuration directory")
	}
	if !c.Window.Valid() {
		return errors.New("no such window: " + string(c.Window))
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := path(dir) + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path(dir)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Unread says whether the classic window still holds preferences the native
// one needs: up to 1.11 it kept the language, the theme, the columns and the
// saved filters in its webview's localStorage, which only a webview can read.
// Opened without them straight after an update from there, the native window
// would show none, and what was chosen again would win over them for good. A
// webview nobody sees hands them over first (internal/webview/handover.go).
//
// Such an installation has been used, holds no preference in Go's files, and
// has no choice of window, which every start since then writes.
func Unread(dir string) bool {
	if dir == "" || exists(path(dir)) {
		return false
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "interface", "*.pref")); len(kept) > 0 {
		return false
	}
	return used(dir)
}

// used says whether SyslogStudio ever ran on dir.
func used(dir string) bool {
	for _, name := range []string{"config.json", "logs.db", "logs.db.enc"} {
		if exists(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}

// Settle writes the choice where there is none, so that the next start does
// not take this installation for one from before there was one to make. A new
// installation knew no other window: this one has nothing to introduce.
func Settle(dir string) error {
	if exists(path(dir)) {
		return nil
	}
	return Save(dir, Choice{Window: Native, Welcomed: !used(dir)})
}

// Settled says whether the choice is there.
func Settled(dir string) bool { return exists(path(dir)) }

// exists answers yes to what it cannot tell: a file that cannot be read is
// not one to write over.
func exists(p string) bool {
	_, err := os.Stat(p)
	return !errors.Is(err, os.ErrNotExist)
}
