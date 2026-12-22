//go:build !windows

package app

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// longestSocket is what macOS takes of a socket's path, its last byte left
// out; Linux takes four more.
const longestSocket = 103

// instanceSocket is in the data directory, which is what there is one window
// of, and which only its owner may enter. A directory whose path is too long
// for a socket has it among the temporary files, under a name of its own.
func instanceSocket(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	path := filepath.Join(dir, "window.sock")
	if len(path) <= longestSocket {
		return path
	}
	sum := sha256.Sum256([]byte(dir))
	return filepath.Join(os.TempDir(), fmt.Sprintf("syslogstudio-%d-%x.sock", os.Getuid(), sum[:8]))
}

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
	path := instanceSocket(dir)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// Anybody may write among the temporary files, and somebody else's socket
	// there would answer in the window's place.
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return nil, errors.New("the socket is somebody else's")
	}
	return net.DialTimeout("unix", path, timeout)
}

func letForeground() {}
