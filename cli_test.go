package main

import (
	"os"
	"path/filepath"
	"testing"

	"SyslogStudio/internal/windowpref"
)

// An updated copy is relaunched with the process it replaces, and waits for it.
func TestAfterUpdatePID(t *testing.T) {
	tests := []struct {
		args []string
		pid  int
		ok   bool
	}{
		{[]string{"--after-update", "4242"}, 4242, true},
		{[]string{"--background", "--after-update", "7"}, 7, true},
		{[]string{"--after-update"}, 0, false},
		{[]string{"--after-update", "x"}, 0, false},
		{[]string{"--after-update", "-3"}, -3, false},
		{nil, 0, false},
	}
	for _, tt := range tests {
		pid, ok := afterUpdatePID(tt.args)
		if ok != tt.ok || (ok && pid != tt.pid) {
			t.Errorf("afterUpdatePID(%q) = %d, %v; want %d, %v", tt.args, pid, ok, tt.pid, tt.ok)
		}
	}
}

func TestWindowToOpen(t *testing.T) {
	const native, webview = windowpref.Native, windowpref.WebView
	fresh, classic, before := t.TempDir(), t.TempDir(), t.TempDir()
	if err := windowpref.Save(classic, windowpref.Choice{Window: webview}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(before, "logs.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		what               string
		args               []string
		dir                string
		has, only, reading bool
		want               windowpref.Window
	}{
		{"a new installation", nil, fresh, true, false, false, native},
		{"at sign-in", []string{"--background"}, fresh, true, false, false, native},
		{"the classic one, chosen", nil, classic, true, false, false, webview},
		{"chosen, but not in this build", nil, classic, false, false, false, native},
		{"named over the choice", []string{"ui"}, classic, true, false, false, native},
		{"the classic one, named", []string{"classic", "--background"}, fresh, true, false, false, webview},
		{"after an update", nil, before, true, false, false, webview},
		{"with a screen reader", nil, fresh, true, false, true, webview},
		{"named, with a screen reader", []string{"ui"}, fresh, true, false, true, native},
		{"wails dev", []string{"ui"}, fresh, true, true, false, webview},
	} {
		if got := windowToOpen(tt.args, tt.dir, tt.has, tt.only, func() bool { return tt.reading }); got != tt.want {
			t.Errorf("%s opens %q, want %q", tt.what, got, tt.want)
		}
	}
}
