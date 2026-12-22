package native

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"gioui.org/layout"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/icon"
)

// "Ask the assistant" about the messages selected. They are attached to the
// question the person then writes, and sent only with it.

// attachment is something of the window a question is about. label is what the
// panel shows for it; text is what the agent is sent, never drawn.
// hosts are the names of the devices in it, which nothing else tells from
// ordinary words.
type attachment struct {
	label, text string
	hosts       []string
}

// maxAttached is how much of it is sent, in bytes: enough for a device's
// interfaces, and little beside what the agent reads of itself.
const maxAttached = 24 << 10

// clipped is lines joined, as many as fit, saying how many were left out.
func clipped(lines []string) string {
	size := 0
	for i, l := range lines {
		if size += len(l) + 1; size > maxAttached && i > 0 {
			return strings.Join(lines[:i], "\n") + fmt.Sprintf("\n(%d more lines are not attached)", len(lines)-i)
		}
	}
	return strings.Join(lines, "\n")
}

// withAttached is the question as the agent is sent it. What a device wrote
// cannot end the block it is in.
func withAttached(question string, a *attachment) string {
	if a == nil {
		return question
	}
	text := strings.ReplaceAll(a.text, "</attached", "</ attached")
	return question + "\n\n<attached>\n" + text + "\n</attached>"
}

// askAbout opens the panel on a question about messages: the question is
// begun, and the person sends it as it is or writes their own.
func (u *ui) askAbout(msgs []*models.SyslogMessage) {
	p := &u.assist
	if !p.found {
		return
	}
	text := u.tr.T("native.assistant.explain")
	p.attached = u.attach(msgs)
	if strings.TrimSpace(p.question.Text()) == "" {
		p.question.SetText(text)
		// Selected: typing replaces it.
		p.question.SetCaret(len([]rune(text)), 0)
	}
	if !p.open {
		u.toggleAssistant()
	}
	p.focus = true
}

// attachedView is what the next question is about, above it.
func (u *ui) attachedView(gtx C) D {
	p, th := &u.assist, u.th
	if p.attached == nil {
		return D{}
	}
	return layout.Inset{Top: 8}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx C) D { return u.aboutLine(gtx, p.attached.label) }),
			layout.Rigid(th.IconButton(&p.detach, "x").Smaller().Layout),
		)
	})
}

func (u *ui) aboutLine(gtx C, label string) D {
	c := u.th.C
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
		layout.Rigid(func(gtx C) D { return icon.Layout(gtx, "clipboard-list", 13, c.Accent) }),
		layout.Rigid(layout.Spacer{Width: 6}.Layout),
		layout.Flexed(1, u.th.Label(12, c.TextLight, u.shownLabel(label)).Layout),
	)
}

// attach are messages as a question carries them. The label is the window's
// to show, and says what the window does.
func (u *ui) attach(msgs []*models.SyslogMessage) *attachment {
	a := &attachment{label: u.tr.T("log.messageCount", "count", len(msgs))}
	if len(msgs) == 1 {
		a.label = strings.TrimSpace(msgs[0].Hostname + " " + msgs[0].AppName)
		a.label = strings.TrimPrefix(a.label+" · "+agent.Cut(agent.OneLine(msgs[0].Message), 80), " · ")
	}
	lines := []string{"messages received by SyslogStudio, as the person selected them"}
	for _, m := range msgs {
		// One line each, so that a message cannot pass for the next.
		line := fmt.Sprintf("%s severity=%s facility=%s source=%s host=%s app=%s message: %s", m.Timestamp.Format(time.RFC3339), m.SeverityLabel,
			m.FacilityLabel, m.SourceIP, m.Hostname, m.AppName, m.Message)
		if len(msgs) == 1 {
			line += " raw: " + m.RawMessage
		}
		lines = append(lines, agent.Cut(agent.OneLine(line), 4000))
		if m.Hostname != "" && !slices.Contains(a.hosts, m.Hostname) {
			a.hosts = append(a.hosts, m.Hostname)
		}
	}
	a.text = clipped(lines)
	return a
}
