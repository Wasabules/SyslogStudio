package app

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"path/filepath"
	"strings"
	"time"

	"SyslogStudio/internal/sysvc"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// instancePipe is named after the data directory, which is what there is one
// window of.
func instancePipe(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	sum := sha256.Sum256([]byte(strings.ToLower(dir)))
	return `\\.\pipe\SyslogStudio-window-` + hex.EncodeToString(sum[:8])
}

func listenInstance(dir string) (net.Listener, error) {
	self, err := sysvc.CurrentUserSID()
	if err != nil {
		return nil, err
	}
	// For this account alone.
	return winio.ListenPipe(instancePipe(dir), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + self + ")"})
}

func dialInstance(dir string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(instancePipe(dir), &timeout)
}

var allowSetForegroundWindow = windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow")

// letForeground lets the first process put its window in front. Windows gives
// that right to the program the person just started, which is this one.
func letForeground() {
	const anyProcess = 0xFFFFFFFF
	_, _, _ = allowSetForegroundWindow.Call(anyProcess)
}
