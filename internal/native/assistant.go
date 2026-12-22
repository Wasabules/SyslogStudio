package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"gioui.org/gesture"
	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/agentcli"
	"SyslogStudio/internal/app"
	"SyslogStudio/internal/assistant"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
)

// The Assistant is a panel at the right of the page (design/mcp.md): the
// person asks, and the agent they already have answers with SyslogStudio's tools
// and no other (internal/assistant). It is offered where such an agent is
// installed, and nowhere else.
//
// The conversation is written nowhere. It is held by the ui, which outlives a
// window closed to the tray and opened again.

type assistantSource interface {
	FindAssistant(context.Context) (agentcli.Program, bool)
	StartAssistant(path, language string, emit func(assistant.Event)) (app.AssistantSession, error)
	RevealAgent(text string) string
	PlanProposal(tool, input string) (*agent.Proposal, error)
}

// chatKind is who wrote an entry.
type chatKind int

const (
	chatQuestion chatKind = iota
	chatAnswer
	chatCall
	chatProblem
	chatStopped
)

type chatEntry struct {
	kind chatKind
	text string
	// A call's: its ID, what it was, whether it ended, and whether it was
	// refused.
	id           string
	tool, input  string
	done, failed bool
	// offer is what the call proposed, once it is known to be sound
	// (proposal.go).
	offer *proposal
	// about is what a question was attached to.
	about string
	copy  widget.Clickable

	// blocks are the answer read as Markdown, readFrom what it was read from.
	blocks   []noteBlock
	readFrom string

	// seen is the text as it was last shown, and what of.
	seen struct {
		of, as         string
		masked, hidden bool
	}
}

type assistantPanel struct {
	// looked says the agent was looked for; found that there is one.
	looked, found bool
	program       agentcli.Program

	open bool
	// access is what Settings > AI agent allows, read when the panel opens,
	// when the settings close and at each question.
	access       app.AgentSettings
	accessRead   bool
	settingsOpen bool

	session app.AssistantSession
	// gen tells a session's news from those of the one before it.
	gen                           int
	starting, answering, stopping bool
	entries                       []*chatEntry
	// outcomes are what became of the proposals since the last question.
	outcomes []string

	// attached is what the next question is about (assistantask.go).
	attached *attachment
	detach   widget.Clickable
	question widget.Editor
	list     widget.List
	welcome  widget.List
	send     widget.Clickable
	stop     widget.Clickable
	fresh    widget.Clickable
	hide     widget.Clickable
	allow    widget.Clickable
	ready    [4]widget.Clickable
	freshTip kit.Tip
	focus    bool

	width   unit.Dp
	resize  gesture.Drag
	drawnAt int
	grab    float32
	// over says it is drawn over the page, which has no room beside it.
	over bool
}

func (p *assistantPanel) init() {
	p.question.Submit = true
	p.list.Axis = layout.Vertical
	p.list.ScrollToEnd = true
}

// lookForAssistant finds the agent, once, after the window has started: it is
// a program to run, and nothing waits for it.
func (u *ui) lookForAssistant() {
	p := &u.assist
	if p.looked || u.agents == nil {
		return
	}
	p.looked = true
	src := u.agents
	go func() {
		prog, ok := src.FindAssistant(context.Background())
		u.box.post(func() { p.program, p.found = prog, ok })
	}()
}

func (u *ui) readAssistantAccess() {
	p, src := &u.assist, u.agents
	go func() {
		s := src.AgentSettings()
		u.box.post(func() { p.access, p.accessRead = s, true })
	}()
}

func (u *ui) toggleAssistant() {
	p := &u.assist
	if !p.found {
		return
	}
	p.open = !p.open
	if p.open {
		p.focus = true
		u.readAssistantAccess()
	}
}

// updateAssistant reads the panel's input, before it is laid out.
func (u *ui) updateAssistant(gtx C) {
	p := &u.assist
	if u.settings.open != p.settingsOpen {
		if p.settingsOpen = u.settings.open; !p.settingsOpen && p.open {
			u.readAssistantAccess()
		}
	}
	if u.assistButton.click.Clicked(gtx) || p.hide.Clicked(gtx) {
		u.toggleAssistant()
	}
	for {
		ev, ok := gtx.Event(key.Filter{Required: key.ModShortcut, Name: "I"})
		if !ok {
			break
		}
		// Under a dialog it would open unseen.
		if e, is := ev.(key.Event); is && e.State == key.Press && len(u.wasShown) == 0 {
			u.toggleAssistant()
		}
	}
	if !p.open {
		return
	}
	for {
		ev, ok := p.question.Update(gtx)
		if !ok {
			break
		}
		if _, submit := ev.(widget.SubmitEvent); submit {
			u.askAssistant(p.question.Text())
		}
	}
	if p.send.Clicked(gtx) {
		u.askAssistant(p.question.Text())
	}
	if p.stop.Clicked(gtx) && p.answering && p.session != nil {
		p.stopping = true
		p.session.Stop()
	}
	if p.detach.Clicked(gtx) {
		p.attached, p.focus = nil, true
	}
	if p.fresh.Clicked(gtx) {
		p.restart()
	}
	if p.allow.Clicked(gtx) {
		u.settings.show(u, tabAgent)
	}
	for i := range p.ready {
		if p.ready[i].Clicked(gtx) {
			u.askAssistant(u.readyQuestions()[i])
		}
	}
	for _, e := range p.entries {
		if e.copy.Clicked(gtx) {
			u.copy(gtx, u.shownChat(e))
		}
	}
	u.updateProposals(gtx)
	if p.focus {
		p.focus = false
		gtx.Execute(key.FocusCmd{Tag: &p.question})
	}
}

// restart forgets the conversation.
func (p *assistantPanel) restart() {
	if s := p.session; s != nil {
		go s.Close()
	}
	p.session, p.entries, p.attached, p.outcomes = nil, nil, nil, nil
	p.gen++
	p.starting, p.answering, p.stopping, p.focus = false, false, false, true
}

func (p *assistantPanel) add(e *chatEntry) { p.entries = append(p.entries, e) }

// ask sends a question, starting the agent when it is the first.
func (u *ui) askAssistant(question string) {
	p := &u.assist
	question = strings.TrimSpace(question)
	if question == "" || p.answering || p.accessRead && !p.access.Enabled {
		return
	}
	p.question.SetText("")
	entry := &chatEntry{kind: chatQuestion, text: question}
	question = strings.Join(append(p.outcomes, withAttached(question, p.attached)), "\n")
	p.outcomes = nil
	var hosts []string
	if p.attached != nil {
		hosts = p.attached.hosts
		entry.about, p.attached = p.attached.label, nil
	}
	p.add(entry)
	p.answering, p.stopping = true, false
	p.list.Position.BeforeEnd = false
	u.readAssistantAccess()
	if p.session != nil {
		if err := p.session.Ask(question, hosts...); err != nil {
			u.assistantSaid(p.gen, assistant.Event{Kind: assistant.Ended, Err: err})
		}
		return
	}
	p.starting = true
	p.gen++
	gen, src, path, language := p.gen, u.agents, p.program.Path, i18n.Names[u.tr.Locale()]
	emit := func(e assistant.Event) { u.box.post(func() { u.assistantSaid(gen, e) }) }
	go func() {
		s, err := src.StartAssistant(path, language, emit)
		if err == nil {
			err = s.Ask(question, hosts...)
		}
		u.box.post(func() {
			if p.gen != gen {
				// Forgotten while it started.
				if s != nil {
					go s.Close()
				}
				return
			}
			p.starting = false
			if err != nil {
				if s != nil {
					go s.Close()
				}
				u.assistantSaid(gen, assistant.Event{Kind: assistant.Ended, Err: err})
				return
			}
			p.session = s
		})
	}()
}

// assistantSaid takes what a session says.
func (u *ui) assistantSaid(gen int, e assistant.Event) {
	p := &u.assist
	if p.gen != gen {
		return
	}
	switch e.Kind {
	case assistant.Text:
		if n := len(p.entries); n > 0 && p.entries[n-1].kind == chatAnswer {
			p.entries[n-1].text += e.Text
		} else if text := strings.TrimLeft(e.Text, "\n"); text != "" {
			p.add(&chatEntry{kind: chatAnswer, text: text})
		}
	case assistant.Call:
		p.add(&chatEntry{kind: chatCall, id: e.ID, tool: e.Tool, input: e.Input, text: callLine(e.Tool, e.Input)})
	case assistant.CallDone:
		if i := slices.IndexFunc(p.entries, func(c *chatEntry) bool { return c.kind == chatCall && c.id == e.ID }); i >= 0 {
			c := p.entries[i]
			c.done, c.failed = true, e.Failed
			if !e.Failed && agent.Proposes(c.tool) {
				u.readProposal(c)
			}
		}
	case assistant.Done, assistant.Ended:
		p.answering, p.stopping = false, false
		for _, c := range p.entries {
			c.done = true
		}
		if e.Kind == assistant.Ended {
			p.session, p.starting = nil, false
			p.gen++
		}
		if e.Stopped {
			p.add(&chatEntry{kind: chatStopped, text: u.tr.T("native.assistant.stopped")})
		}
		if e.Err != nil {
			p.add(&chatEntry{kind: chatProblem, text: u.assistantProblem(e.Err)})
		}
	}
}

// assistantProblem is what went wrong, in the window's language where it is
// one of what is known to.
func (u *ui) assistantProblem(err error) string {
	switch {
	case errors.Is(err, assistant.ErrSignedOut):
		return u.tr.T("native.assistant.signedOut", "name", u.assist.program.Name)
	case errors.Is(err, assistant.ErrTools):
		return u.tr.T("native.assistant.otherTools", "name", u.assist.program.Name)
	case errors.Is(err, assistant.ErrServer):
		return u.tr.T("native.assistant.noServer", "name", u.assist.program.Name)
	}
	return err.Error()
}

// callLine is a call as the panel shows it: the tool, and what it asks.
func callLine(tool, input string) string {
	var in map[string]any
	if json.Unmarshal([]byte(input), &in) != nil {
		return tool
	}
	line := []string{tool}
	take := func(k string) {
		switch v := in[k].(type) {
		case string:
			line = append(line, v)
		case []any:
			for i, x := range v {
				if i == 4 {
					line = append(line, "…")
					break
				}
				if s, ok := x.(string); ok {
					line = append(line, s)
				}
			}
		}
		delete(in, k)
	}
	for _, k := range []string{"name", "by", "query", "search", "host", "source"} {
		take(k)
	}
	rest := make([]string, 0, len(in))
	for k, v := range in {
		switch v.(type) {
		case string, float64, bool:
			rest = append(rest, fmt.Sprintf("%s=%v", k, v))
		}
	}
	slices.Sort(rest)
	out := []rune(strings.Join(append(line, rest...), " "))
	if len(out) > 160 {
		out = append(out[:160], '…')
	}
	return string(out)
}

func (u *ui) readyQuestions() [4]string {
	tr := u.tr
	return [4]string{tr.T("native.assistant.ready1"), tr.T("native.assistant.ready2"), tr.T("native.assistant.ready3"), tr.T("native.assistant.ready4")}
}

// shownChat is an entry as the person reads it: with the real names where the
// agent was given stand-ins, and with the window's own in anonymous mode.
func (u *ui) shownChat(e *chatEntry) string {
	seen, masked := &e.seen, u.assist.access.Masked
	if seen.of == e.text && seen.masked == masked && seen.hidden == u.anonymous {
		return seen.as
	}
	seen.of, seen.masked, seen.hidden = e.text, masked, u.anonymous
	seen.as = e.text
	if masked {
		seen.as = u.agents.RevealAgent(seen.as)
	}
	seen.as = u.shownLabel(seen.as)
	return seen.as
}

// shownLabel is a text of the window's own, hidden in anonymous mode.
func (u *ui) shownLabel(s string) string {
	if u.anonymous {
		return u.masks.Text(u.masks.Known(s))
	}
	return s
}

// beside is the width it takes from the page.
func (p *assistantPanel) beside(gtx C) unit.Dp {
	if !p.open || p.over {
		return 0
	}
	return gtx.Metric.PxToDp(p.drawnAt)
}
