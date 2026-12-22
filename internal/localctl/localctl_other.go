//go:build !linux && !darwin && !windows

package localctl

import (
	"net"
	"time"
)

// Listen has nothing to listen on here.
func Listen(string) (net.Listener, error) { return nil, ErrUnsupported }

// Dial has nothing to connect to here.
func Dial(string, time.Duration) (net.Conn, error) { return nil, ErrNone }
