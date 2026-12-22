package mcpserver

import (
	"errors"
	"time"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/remote"
	"SyslogStudio/internal/sysvc"
)

// What is said when nothing can be asked.
var (
	errNotRunning = errors.New("SyslogStudio is not running: the person has to open it, or start its service")
	errSealed     = errors.New("SyslogStudio's service seals what it receives, and only the window can read it: the person has to open SyslogStudio")
	errDenied     = errors.New("SyslogStudio's service runs, but does not admit this account: the person has to open SyslogStudio, which can ask an administrator for it")
)

// service is the system service, when it runs and lets this account in, as
// the window would drive it.
func service(version string) (agent.Source, func(), error) {
	if !sysvc.Supported() {
		return nil, nil, errNotRunning
	}
	info, err := sysvc.Query()
	if err != nil || !info.Installed || info.State != "running" {
		return nil, nil, errNotRunning
	}
	conn, err := sysvc.DialControl(2 * time.Second)
	if errors.Is(err, sysvc.ErrAccessDenied) {
		return nil, nil, errDenied
	}
	if err != nil {
		return nil, nil, err
	}
	c, err := remote.NewClient(conn, version, nil)
	if err != nil {
		return nil, nil, err
	}
	if c.GetInboxStatus().Sealed {
		c.Close()
		return nil, nil, errSealed
	}
	return c, c.Close, nil
}
