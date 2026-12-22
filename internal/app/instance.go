package app

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"SyslogStudio/internal/storage"
)

// One window per data directory. A second launch shows the window there is and
// ends: relaunching is the way back to a hidden window on a desktop with no
// usable tray, and two of them would fight over port 514 and the database.
//
// The lock says which process is the first, and the endpoint beside it carries
// the second's request. Both windows go through here, so that launching one
// finds the other.

// What a later launch asks of the first: to show its window, or nothing, for a
// start at sign-in, which nobody asked a window of.
const (
	askShow  = "show"
	askQuiet = "quiet"
	answered = "ok"
)

// claimPatience is how long a launch waits for the process that has the lock
// to answer or to end: one that is quitting still flushes its database.
const claimPatience = 5 * time.Second

// claimWindow makes this process the one with a window on dir, and calls show
// when another launch asks for it. first is false when a process already is,
// and was told: this one has nothing left to do.
//
// A failure to find out answers first: the engine's own lock still stands
// between the database and a second process, and says so in the window.
func claimWindow(dir string, quiet bool, patience time.Duration, show func()) (release func(), first bool) {
	ask := askShow
	if quiet {
		ask = askQuiet
	}
	for deadline := time.Now().Add(patience); ; time.Sleep(50 * time.Millisecond) {
		unlock, err := storage.LockWindow(dir)
		if err == nil {
			ln, err := listenInstance(dir)
			if err != nil {
				slog.Warn("another launch will not find this window", "error", err)
				return unlock, true
			}
			go answerLaunches(ln, show)
			return func() { ln.Close(); unlock() }, true
		}
		if !errors.Is(err, storage.ErrDirInUse) {
			slog.Warn("could not tell whether another window is open", "error", err)
			return func() {}, true
		}
		if tellInstance(dir, ask) == nil {
			return func() {}, false
		}
		if time.Now().After(deadline) {
			slog.Warn("another process holds the window's lock and does not answer")
			return func() {}, true
		}
	}
}

func answerLaunches(ln net.Listener, show func()) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if strings.TrimSpace(string(buf[:n])) == askShow {
				show()
			}
			io.WriteString(conn, answered+"\n")
		}()
	}
}

func tellInstance(dir, ask string) error {
	conn, err := dialInstance(dir, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	letForeground()
	if _, err := io.WriteString(conn, ask+"\n"); err != nil {
		return err
	}
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(buf[:n])) != answered {
		return errors.New("an answer that is not SyslogStudio's")
	}
	return nil
}
