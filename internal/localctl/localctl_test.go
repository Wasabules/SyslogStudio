package localctl

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// answers says "here" to whoever connects for dir, until the test ends.
func answers(t *testing.T, dir string) {
	t.Helper()
	l, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "here")
			conn.Close()
		}
	}()
}

func said(t *testing.T, dir string) string {
	t.Helper()
	conn, err := Dial(dir, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b, _ := io.ReadAll(conn)
	return string(b)
}

// A directory is answered for by one process, whatever the length of its path,
// and not by another directory's.
func TestADirectoryIsAnsweredForByItsOwn(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("long", 30))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{t.TempDir(), long} {
		if _, err := Dial(dir, time.Second); !errors.Is(err, ErrNone) {
			t.Errorf("with nobody there: %v", err)
		}
		answers(t, dir)
		if got := said(t, dir); got != "here" {
			t.Errorf("answered %q", got)
		}
		if l, err := Listen(dir); !errors.Is(err, ErrTaken) {
			t.Errorf("a second one: %v, %v", l, err)
		}
	}
	if _, err := Dial(t.TempDir(), time.Second); !errors.Is(err, ErrNone) {
		t.Errorf("a third directory is answered for: %v", err)
	}
}

func TestTheSocketIsItsOwnersAndReplacesNothingElse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a pipe there")
	}
	dir := t.TempDir()
	path := socketPathOf(dir)
	l, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the socket: %v, %v", info, err)
	}
	l.Close()
	_ = os.Remove(path)
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := Listen(dir); err == nil {
		l.Close()
		t.Error("a file that is no socket was replaced")
	}
	if body, _ := os.ReadFile(path); string(body) != "mine" {
		t.Error("the file is gone")
	}
	_ = os.Remove(path)
}
