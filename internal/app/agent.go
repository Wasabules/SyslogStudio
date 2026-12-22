package app

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/agentcli"
	"SyslogStudio/internal/autostart"
	"SyslogStudio/internal/updater"
)

// What an AI agent may read of this application, and Settings > AI agent, which
// says so (design/mcp.md). The section is the native window's alone, and goes
// through Lifecycle: a page able to call this could give itself the access.

// answerAgents has this window answer the agents of the account, until stop.
//
// What they read is the Backend's: the window's own engine, or the service it
// drives. The buffer of a backup opened to be read is not theirs.
func (l *Lifecycle) answerAgents() (stop func()) {
	if l.a.GetDataDirConflict() != "" {
		// Another process has the directory, and answers for it.
		return func() {}
	}
	return l.agents.Listen()
}

func (a *App) answerer() *agent.Answerer {
	return &agent.Answerer{Dir: a.prefs.Dir(), Version: updater.GetAppVersion(), Source: func() (agent.Source, func(), error) {
		return a.Backend, func() {}, nil
	}}
}

// AgentSettings is what the section shows.
type AgentSettings struct {
	agent.Access
	// Problem is why the access or the record could not be read; nothing is
	// allowed when it is the access.
	Problem string
	// ClaudeCode is the command that adds SyslogStudio to Claude Code; Config
	// is what the other programs read, the mcpServers object most of them
	// share.
	ClaudeCode, Config string
	// Calls are the newest calls, the newest first.
	Calls []agent.Call
}

// recentCalls is how many calls the section lists.
const recentCalls = 15

// AgentSettings is the section, read afresh.
func (l *Lifecycle) AgentSettings() AgentSettings {
	dir := l.a.prefs.Dir()
	var s AgentSettings
	var err error
	if s.Access, err = agent.Load(dir); err != nil {
		s.Problem = err.Error()
	}
	s.ClaudeCode, s.Config = agentConnect(agentCommand(), runtime.GOOS)
	if s.Calls, err = agent.Recent(dir, recentCalls); err != nil && s.Problem == "" {
		s.Problem = err.Error()
	}
	return s
}

// ChangeAgentAccess changes what agents may read. It holds from their next
// question.
func (l *Lifecycle) ChangeAgentAccess(change func(*agent.Access)) error {
	return agent.Change(l.a.prefs.Dir(), change)
}

// AgentPrograms are the agents installed for this person, each with whether it
// starts this copy's server. It starts each of them to know, so it is asked
// for when the section is opened, not every time it is read.
func (l *Lifecycle) AgentPrograms(ctx context.Context) []agentcli.Program {
	return agentcli.List(ctx, agentCommand())
}

// ConnectAgent adds this copy's server to the program id.
func (l *Lifecycle) ConnectAgent(ctx context.Context, id string) error {
	return agentcli.Connect(ctx, id, agentCommand())
}

// DisconnectAgent takes it out again.
func (l *Lifecycle) DisconnectAgent(ctx context.Context, id string) error {
	return agentcli.Disconnect(ctx, id)
}

// agentCommand is how a program outside starts this copy's server.
func agentCommand() []string {
	exe, err := autostart.Executable()
	if err != nil {
		exe = "SyslogStudio"
	}
	return []string{exe, "mcp"}
}

// agentConnect writes that command as Claude Code's own command line, and as
// the JSON the others keep.
func agentConnect(command []string, goos string) (claudeCode, config string) {
	words := []string{"claude", "mcp", "add", "--scope", "user", agentcli.ServerName, "--"}
	for _, w := range command {
		words = append(words, shellWord(w, goos))
	}
	body, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{
		agentcli.ServerName: map[string]any{"command": command[0], "args": command[1:]},
	}}, "", "  ")
	return strings.Join(words, " "), string(body)
}

// shellWord quotes a word for the shell a person of that system pastes into:
// double quotes on Windows, which cmd and PowerShell both read and no path can
// contain, single ones elsewhere.
func shellWord(w, goos string) string {
	plain := !strings.ContainsFunc(w, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(`-_./:\+@`, r))
	})
	switch {
	case goos == "windows" && plain:
		return w
	case goos == "windows":
		return `"` + w + `"`
	case plain && !strings.Contains(w, `\`):
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
}
