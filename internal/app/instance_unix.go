//go:build !windows

package app

import (
	"net"
	"os"
	"path/filepath"
	"time"
)

// instanceSocket is in the data directory, which is what there is one window
// of, and which only its owner may enter.
func instanceSocket(dir string) string { return filepath.Join(dir, "window.sock") }

func listenInstance(dir string) (net.Listener, error) {
	path := instanceSocket(dir)
	// Left by a process that was killed: the lock is held, so nobody listens.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func dialInstance(dir string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", instanceSocket(dir), timeout)
}

func letForeground() {}
