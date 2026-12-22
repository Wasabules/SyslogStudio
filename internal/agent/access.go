// Package agent is what an AI agent may ask of SyslogStudio, what it is
// answered, and what it asked: the access the person gave it in Settings >
// Agent (agent.json), the answers, and the record of its calls
// (agent-log.jsonl), both files beside config.json.
//
// The agent's own program starts `SyslogStudio mcp` (internal/mcpserver), which
// opens nothing: it passes each question to the SyslogStudio that is running —
// the window, or --headless — over a channel only this account can use
// (internal/localctl). The access is read there, at every question, so that one
// taken back holds from the next, with nothing to restart (design/mcp.md).
package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// FileName is the access's name in the data directory.
const FileName = "agent.json"

// Access is what the person allows.
type Access struct {
	// Enabled is whether an agent may read anything at all.
	Enabled bool `json:"enabled"`
	// Masked has it read stand-ins for addresses, hostnames and users, those
	// of the anonymous mode, in the place of the real ones.
	Masked bool `json:"masked,omitempty"`
}

// Load reads the access. A file that is absent allows nothing, and neither
// does one that cannot be read, whose error is returned beside it: a damaged
// file must never be read as a permission.
func Load(dir string) (Access, error) {
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return Access{}, nil
	}
	if err != nil {
		return Access{}, err
	}
	var a Access
	if err := json.Unmarshal(raw, &a); err != nil {
		return Access{}, err
	}
	return a, nil
}

// changing serialises the changes, each of which reads the file, changes it
// and writes it.
var changing sync.Mutex

// Change reads the access, has change change it, and writes it. A file that
// cannot be read is written over: it allowed nothing.
func Change(dir string, change func(*Access)) error {
	changing.Lock()
	defer changing.Unlock()
	a, _ := Load(dir)
	change(&a)
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Renamed over the old one, so that a reader finds one or the other whole.
	tmp, err := os.CreateTemp(dir, ".agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, FileName))
}
