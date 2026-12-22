// Package localctl is where the SyslogStudio that has a data directory — the
// window, or --headless — answers the other SyslogStudio processes of the same
// account: the server an AI agent's program starts (design/mcp.md). The system
// service has a channel of its own (internal/sysvc), which admits the accounts
// an administrator allowed; this one admits the account it runs under and
// nobody else.
//
// It is a Unix socket in the directory, or a named pipe on Windows whose name
// is drawn from the directory's. What is said over it is internal/agent's.
package localctl

import "errors"

var (
	// ErrNone means that nothing answers for the directory: no SyslogStudio
	// runs, or one from before this channel.
	ErrNone = errors.New("no SyslogStudio is running on this data directory")
	// ErrNotOurs means that what answers belongs to another account.
	ErrNotOurs = errors.New("what answers for this data directory runs under another account")
	// ErrTaken means that another process already answers for the directory.
	ErrTaken = errors.New("another process already answers for this data directory")
	// ErrUnsupported means that there is no such channel on this system.
	ErrUnsupported = errors.New("no local channel on this system")
)
