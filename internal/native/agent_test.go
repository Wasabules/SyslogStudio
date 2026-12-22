package native

import (
	"context"
	"errors"
	"image"
	"sync"
	"testing"
	"time"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/agentcli"
	"SyslogStudio/internal/app"
	"SyslogStudio/internal/native/i18n"
)

type fakeAgents struct {
	fakeAssistant
	mu       sync.Mutex
	st       app.AgentSettings
	programs []agentcli.Program
	fail     error
}

func newFakeAgents() *fakeAgents {
	return &fakeAgents{
		st: app.AgentSettings{ClaudeCode: "claude mcp add --scope user syslogstudio -- /opt/SyslogStudio mcp", Config: `{"mcpServers": {}}`},
		programs: []agentcli.Program{
			{ID: "claude-code", Name: "Claude Code", Version: "2.1.0", State: agentcli.Absent, CanRemove: true},
			{ID: "codex", Name: "Codex", State: agentcli.Elsewhere, CanRemove: true},
		},
	}
}

func (a *fakeAgents) AgentSettings() app.AgentSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st
}

func (a *fakeAgents) ChangeAgentAccess(change func(*agent.Access)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	change(&a.st.Access)
	return nil
}

func (a *fakeAgents) AgentPrograms(context.Context) []agentcli.Program {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]agentcli.Program(nil), a.programs...)
}

func (a *fakeAgents) set(id string, st agentcli.State) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.programs {
		if a.programs[i].ID == id {
			a.programs[i].State = st
		}
	}
	return a.fail
}

func (a *fakeAgents) ConnectAgent(_ context.Context, id string) error {
	return a.set(id, agentcli.Connected)
}
func (a *fakeAgents) DisconnectAgent(_ context.Context, id string) error {
	return a.set(id, agentcli.Absent)
}

func openAgent(t *testing.T, a *fakeAgents, locale string, size image.Point) *window {
	w := open(t, newFakeApp(), locale, nil)
	w.size, w.u.agents = size, a
	w.u.settings.show(w.u, tabAgent)
	w.until("the section is read", func() bool { p := &w.u.settings.agent; return p.st != nil && p.looked })
	w.frame()
	return w
}

func TestAnAgentIsAllowedAndConnected(t *testing.T) {
	a := newFakeAgents()
	w := openAgent(t, a, "en", image.Pt(1280, 1600))
	w.click("Let an AI agent read what SyslogStudio receives")
	w.until("the access is given", func() bool { return a.AgentSettings().Enabled })
	if a.AgentSettings().Masked {
		t.Error("and masked, which was not asked")
	}
	w.click("Replace addresses, hostnames and users with stand-ins")
	w.until("the values are masked", func() bool { return a.AgentSettings().Masked })
	w.until("the warning is gone", func() bool {
		return !w.shows("The messages an agent reads are sent to it, and to the service of the model behind it, with the addresses, the names and all that they contain.")
	})

	w.click("Connect")
	// Its button, and not the word: the other program is "Connected to another
	// copy", and the list is read again once the change is said.
	w.until("Claude Code is connected", func() bool {
		return w.shows("Disconnect") && w.shows("Claude Code is connected: open a new session in it.")
	})
	w.click("Disconnect")
	w.until("it is no more", func() bool { return w.shows("Not connected") })
	w.shot("agent")
}

// A change that could not be written is not left on screen as if it were.
func TestAnAccessThatIsNotKeptIsShownAsItIs(t *testing.T) {
	a := newFakeAgents()
	a.fail = errors.New("the disk is full")
	w := openAgent(t, a, "en", image.Pt(1280, 1600))
	w.click("Let an AI agent read what SyslogStudio receives")
	w.until("the failure is said", func() bool { return w.shows("the disk is full") })
	w.until("the box is as before", func() bool { return !w.u.settings.agent.st.Enabled })
}

func TestTheAgentsCallsAreListed(t *testing.T) {
	a := newFakeAgents()
	a.st.Calls = []agent.Call{
		{Time: time.Now(), Client: "Claude Code 2.1.0", Tool: "log_search", Asked: "from: 6h  host: core-sw  severity: error", Outcome: agent.Answered},
		{Time: time.Now(), Client: "Codex", Tool: "status", Outcome: agent.Refused, Error: agent.ErrOff.Error()},
	}
	w := openAgent(t, a, "en", image.Pt(1280, 1600))
	for _, s := range []string{"Claude Code 2.1.0", "log_search  from: 6h  host: core-sw  severity: error", "Answered", "Refused", agent.ErrOff.Error()} {
		if !w.shows(s) {
			t.Errorf("not shown: %q", s)
		}
	}
	w.shot("agent-calls")
	for _, l := range i18n.Supported {
		openAgent(t, a, l, image.Pt(900, 1600)).shot("agent-" + l)
	}
}
