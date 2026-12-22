package native

import (
	"context"
	"time"

	"gioui.org/layout"
	"gioui.org/op"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/agentcli"
	"SyslogStudio/internal/app"
	"SyslogStudio/internal/native/kit"
)

// The settings' Agent section: whether an AI agent may read the messages
// through `SyslogStudio mcp`, how its program is connected, and what it has
// asked (design/mcp.md). Each change is written as it is made and holds from
// the agent's next question.
//
// It is this window's alone: the classic one is a page, and a page that could
// call this could give itself the access.

// agentSource is what the section asks. *app.Lifecycle is one, which is never
// bound to the renderer.
type agentSource interface {
	AgentSettings() app.AgentSettings
	ChangeAgentAccess(change func(*agent.Access)) error
	AgentPrograms(ctx context.Context) []agentcli.Program
	ConnectAgent(ctx context.Context, id string) error
	DisconnectAgent(ctx context.Context, id string) error
}

type agentPane struct {
	f form
	// st is nil until the section was read.
	st     *app.AgentSettings
	asking bool
	next   time.Time

	// programs are the agents installed: nil until they were looked for.
	programs []agentcli.Program
	looking  bool
	looked   bool
	// busy is the program being connected or disconnected.
	busy string
}

// agentEvery is how often the section is read again while it is shown, for
// the calls made meanwhile.
const agentEvery = 3 * time.Second

func (p *agentPane) enter(*ui) { p.next, p.looked = time.Time{}, false }

func (p *agentPane) refresh(gtx C, u *ui) {
	if !p.asking && !gtx.Now.Before(p.next) {
		p.asking, p.next = true, gtx.Now.Add(agentEvery)
		read(u, u.agents.AgentSettings, func(st app.AgentSettings) { p.asking, p.st = false, &st })
	}
	if !p.looked && !p.looking {
		p.look(u)
	}
	gtx.Execute(op.InvalidateCmd{At: p.next})
}

// look finds the agents installed. Each is started to say its version and what
// it is configured with, so it is done when the settings open, and when asked.
func (p *agentPane) look(u *ui) {
	p.looking = true
	ask(u, func() []agentcli.Program { return u.agents.AgentPrograms(context.Background()) }, p.found)
}

func (p *agentPane) found(list []agentcli.Program) {
	p.programs, p.looked, p.looking, p.busy = list, true, false, ""
}

// change connects a program, or disconnects it, then shows how each is.
func (p *agentPane) change(u *ui, prog agentcli.Program, connect bool) {
	p.busy = prog.ID
	work, done := u.agents.DisconnectAgent, u.tr.T("native.agent.disconnected", "name", prog.Name)
	if connect {
		work, done = u.agents.ConnectAgent, u.tr.T("native.agent.connected", "name", prog.Name)
	}
	u.do(func() error { return work(context.Background(), prog.ID) }, func(err error) {
		if err != nil {
			u.say(prog.Name+": "+err.Error(), kit.StateBad)
		} else {
			u.say(done, kit.StateGood)
		}
		p.look(u)
	})
}

// allow writes one change of the access.
func (p *agentPane) allow(u *ui, change func(*agent.Access)) {
	u.save(func() error { return u.agents.ChangeAgentAccess(change) }, func(err error) {
		if err != nil {
			u.say(err.Error(), kit.StateBad)
		}
		p.next = time.Time{} // What is in force then, which a failure left as it was.
	})
}

func (p *agentPane) parts(gtx C, u *ui) []layout.Widget {
	t := u.tr.T
	if u.agents == nil {
		return nil
	}
	p.refresh(gtx, u)
	if p.st == nil {
		return nil // For as long as reading a file takes.
	}
	f, st := &p.f, p.st
	f.begin()
	parts := []layout.Widget{
		u.heading(t("native.agent.title")),
		u.para(t("native.agent.intro")),
		taken(f.tick(u, "enabled", &st.Enabled, t("native.agent.enable")), &st.Enabled, func(on bool) {
			p.allow(u, func(a *agent.Access) { a.Enabled = on })
		}),
		taken(f.tick(u, "masked", &st.Masked, t("native.agent.masked")), &st.Masked, func(on bool) {
			p.allow(u, func(a *agent.Access) { a.Masked = on })
		}),
		u.hint(t("native.agent.maskedHint")),
	}
	if st.Problem != "" {
		parts = append(parts, u.note(kit.StateBad, t("native.agent.problem", "error", st.Problem)))
	}
	if !st.Masked {
		parts = append(parts, u.note(kit.StateWarn, t("native.agent.privacy")))
	}
	parts = append(parts, layout.Spacer{Height: 6}.Layout, u.heading(t("native.assistant.title")), u.hint(t("native.assistant.about")))
	if u.assist.found {
		parts = append(parts, line(0, f.small(u, "assistant", kit.Secondary, t("native.assistant.openIt"), false, func() {
			u.settings.shut(u)
			u.assist.open = false
			u.toggleAssistant()
		})))
	} else {
		parts = append(parts, u.note(kit.StateValue, t("native.assistant.needs")))
	}
	parts = append(parts, layout.Spacer{Height: 6}.Layout, u.heading(t("native.agent.connectTitle")), u.hint(t("native.agent.programsHint")))
	parts = append(parts, p.programParts(u)...)
	parts = append(parts, layout.Spacer{Height: 6}.Layout, u.heading(t("native.agent.byHand")),
		u.hint(t("native.agent.claudeCode")), p.toCopy(u, "command", st.ClaudeCode),
		u.hint(t("native.agent.config")), p.toCopy(u, "config", st.Config),
		layout.Spacer{Height: 6}.Layout, u.heading(t("native.agent.callsTitle")), u.hint(t("native.agent.callsHint")))
	if len(st.Calls) == 0 {
		parts = append(parts, u.empty(t("native.agent.noCalls")))
	}
	for _, call := range st.Calls {
		parts = append(parts, p.call(u, call))
	}
	return parts
}

// programParts are the agents found, each with how it is connected and the
// button that changes it.
func (p *agentPane) programParts(u *ui) []layout.Widget {
	t, c, f := u.tr.T, u.th.C, &p.f
	if !p.looked {
		return []layout.Widget{u.hint(t("native.agent.searching"))}
	}
	var parts []layout.Widget
	if len(p.programs) == 0 {
		parts = append(parts, u.empty(t("native.agent.noPrograms")))
	}
	connected, off := false, p.busy != "" || p.looking
	for _, prog := range p.programs {
		state, col := t("native.agent.stateAbsent"), c.Muted
		button := f.small(u, "connect."+prog.ID, kit.Primary, t("native.agent.connect"), off, func() { p.change(u, prog, true) })
		switch prog.State {
		case agentcli.Connected:
			state, col, connected = t("native.agent.stateConnected"), c.Good, true
			button = orNil(prog.CanRemove, f.small(u, "disconnect."+prog.ID, kit.Secondary, t("native.agent.disconnect"), off, func() { p.change(u, prog, false) }))
		case agentcli.Elsewhere:
			state, col = t("native.agent.stateElsewhere"), c.Warn
			button = f.small(u, "connect."+prog.ID, kit.Primary, t("native.agent.reconnect"), off, func() { p.change(u, prog, true) })
		case agentcli.Unknown:
			state, col = t("native.agent.stateUnknown"), c.Warn
		}
		name := prog.Name
		if prog.Version != "" {
			name += "  " + prog.Version
		}
		parts = append(parts, u.card(ends(
			column(2, u.th.Label(13, c.Text, name).Medium().Layout, u.th.Label(12, col, state).Layout),
			button)))
	}
	if connected && !p.st.Enabled {
		parts = append(parts, u.note(kit.StateWarn, t("native.agent.offNote")))
	}
	return append(parts, line(0, f.small(u, "again", kit.Secondary, t("native.agent.again"), off, func() { p.look(u) })))
}

// toCopy is text to paste elsewhere, with the button that copies it.
func (p *agentPane) toCopy(u *ui, name, s string) layout.Widget {
	b := p.f.press.of("copy." + name)
	return u.card(func(gtx C) D {
		if b.Clicked(gtx) {
			u.copy(gtx, s)
		}
		return layout.Flex{}.Layout(gtx,
			layout.Flexed(1, u.th.Code(12, u.th.C.Text, s).Wrapped(20).Layout),
			layout.Rigid(layout.Spacer{Width: 10}.Layout),
			layout.Rigid(u.th.Button(b, kit.Secondary, u.tr.T("log.copy")).Smaller().Layout),
		)
	})
}

// call is one an agent made: when and by which program, what became of it, and
// what it asked.
func (p *agentPane) call(u *ui, call agent.Call) layout.Widget {
	c, t := u.th.C, u.tr.T
	state, col := t("native.agent.ok"), c.Good
	switch call.Outcome {
	case agent.Failed:
		state, col = t("native.agent.error"), c.Bad
	case agent.Refused:
		state, col = t("native.agent.refused"), c.Warn
	}
	asked, problem := call.Asked, call.Error
	if u.anonymous {
		asked, problem = u.masks.Text(asked), u.masks.Text(problem)
	}
	what := []layout.Widget{u.th.Code(12, c.Text, call.Tool+"  "+asked).Wrapped(3).Layout}
	if problem != "" {
		what = append(what, u.th.Label(12, c.Muted, problem).Wrapped(3).Layout)
	}
	return func(gtx C) D {
		return layout.Flex{}.Layout(gtx,
			layout.Rigid(fixed(150, column(2, u.th.Label(12, c.Muted, u.at(call.Time)).Layout, u.th.Label(12, c.Muted, call.Client).Layout))),
			layout.Rigid(fixed(90, u.th.Label(12, col, state).Layout)),
			layout.Flexed(1, column(2, what...)),
		)
	}
}
