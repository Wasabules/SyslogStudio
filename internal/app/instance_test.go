package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/storage"
)

// A second launch shows the window there is and ends; one at sign-in ends
// without a word; once the first has gone, the next is the first.
func TestASecondLaunchShowsTheFirstWindow(t *testing.T) {
	t.Run("short", func(t *testing.T) { secondLaunch(t, t.TempDir()) })
	// A socket's path has a limit that a directory's has not.
	t.Run("long", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		secondLaunch(t, dir)
	})
}

func secondLaunch(t *testing.T, dir string) {
	shown := make(chan struct{}, 4)
	show := func() { shown <- struct{}{} }
	release, first := claimWindow(dir, false, time.Second, show)
	if !first {
		t.Fatal("alone, and not the first")
	}
	if _, first := claimWindow(dir, false, time.Second, show); first {
		t.Fatal("two windows on one directory")
	}
	select {
	case <-shown:
	case <-time.After(2 * time.Second):
		t.Fatal("the first window was not shown")
	}
	if _, first := claimWindow(dir, true, time.Second, show); first {
		t.Fatal("two windows on one directory, one at sign-in")
	}
	if len(shown) != 0 {
		t.Error("a start at sign-in showed the window")
	}
	if release2, first := claimWindow(t.TempDir(), false, time.Second, show); !first {
		t.Error("another directory's window counts")
	} else {
		release2()
	}
	release()
	release, first = claimWindow(dir, false, time.Second, show)
	if !first {
		t.Fatal("the first has gone, and still is")
	}
	release()
}

// A launch while the first quits waits for it to end; one that never answers
// does not keep the application from opening.
func TestALaunchWaitsForOneThatQuits(t *testing.T) {
	dir := t.TempDir()
	unlock, err := storage.LockWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	asked := time.Now()
	if release, first := claimWindow(dir, false, 200*time.Millisecond, nil); !first || time.Since(asked) < 200*time.Millisecond {
		t.Errorf("first %v after %v", first, time.Since(asked))
	} else {
		release()
	}
	time.AfterFunc(100*time.Millisecond, unlock)
	release, first := claimWindow(dir, false, 10*time.Second, nil)
	if !first {
		t.Fatal("the lock was let go, and nothing opened")
	}
	defer release()
	if _, err := storage.LockWindow(dir); err == nil {
		t.Error("it opened without the lock")
	}
}
