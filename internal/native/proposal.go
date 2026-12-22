package native

import (
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/widget"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
)

// What the assistant proposes is a call of one of its tools that the panel
// draws as a card: everything that would be added, and a button that adds it.
// The call itself changed nothing, and nothing is changed here before the
// button is pressed (internal/agent/propose.go, design/mcp.md).
//
// The card is read before it is trusted: a message, which anybody can send,
// may have talked the agent into it. So it says what the rule does from the
// rule, and not from what the agent says of it alone.

type proposalState int

const (
	proposalOffered proposalState = iota
	proposalApplying
	proposalApplied
	proposalOpened
	proposalDeclined
)

type proposal struct {
	*agent.Proposal
	state proposalState
	// problem is why adding it failed.
	problem string
	// armed is when its buttons answer: a card that comes under the pointer
	// must not take the click meant for something else.
	armed time.Time

	apply, review, decline widget.Clickable
}

const armAfter = 700 * time.Millisecond

// readProposal makes the card of a call that ended well. It is worked out here
// from what the agent asked, so that what is shown is what will be added.
func (u *ui) readProposal(c *chatEntry) {
	src, tool, input := u.agents, c.tool, c.input
	go func() {
		p, err := src.PlanProposal(tool, input)
		if err != nil {
			// The agent was told the same, or is about to be.
			slog.Warn("a proposal of the assistant's was not shown", "tool", tool, "error", err)
			return
		}
		if p.TryOnly {
			return
		}
		u.box.post(func() {
			// Not in a conversation forgotten since.
			if slices.Contains(u.assist.entries, c) {
				c.offer = &proposal{Proposal: p, armed: time.Now().Add(armAfter)}
			}
		})
	}()
}

func (u *ui) updateProposals(gtx C) {
	for _, e := range u.assist.entries {
		p := e.offer
		if p == nil {
			continue
		}
		apply, review, decline := p.apply.Clicked(gtx), p.review.Clicked(gtx), p.decline.Clicked(gtx)
		if gtx.Now.Before(p.armed) || p.state != proposalOffered && (p.state != proposalOpened || !review) {
			continue
		}
		switch {
		case apply:
			u.applyProposal(p)
		case review:
			if p.state == proposalOffered && p.Filter == nil {
				u.tellAssistant(p, "opened in its form, to change it or save it,")
				p.state = proposalOpened
			}
			u.reviewProposal(p)
		case decline:
			p.state = proposalDeclined
			u.tellAssistant(p, "declined")
		}
	}
}

// tellAssistant keeps what became of a proposal for the next question: the
// agent only knows that it was shown.
func (u *ui) tellAssistant(p *proposal, what string) {
	kind := "alert rule"
	switch {
	case p.Source != nil:
		kind = "source rule"
	case p.Route != nil:
		kind = "routing rule"
	case p.Filter != nil:
		kind = "filter"
	}
	u.assist.outcomes = append(u.assist.outcomes, fmt.Sprintf("[SyslogStudio: the person %s the %s %q.]", what, kind, p.Name))
}

func (u *ui) applyProposal(p *proposal) {
	t := u.tr.T
	p.state, p.problem = proposalApplying, ""
	if p.Filter != nil {
		b := &u.logs.bar
		// One of the person's own is not written over.
		name := p.Name
		for n := 2; slices.ContainsFunc(b.saved, func(f savedFilter) bool { return strings.EqualFold(f.Name, name) }); n++ {
			name = fmt.Sprintf("%s (%d)", p.Name, n)
		}
		b.keep(u, name, *p.Filter)
		p.state = proposalApplied
		u.tellAssistant(p, "saved")
		return
	}
	src, plan, said := u.app, *p.Proposal, ""
	work := func() error { return nil }
	switch {
	case plan.Alert != nil:
		failed := t("alerts.saveFailed")
		said, work = t("alerts.ruleSaved"), func() error {
			if src.AddAlertRule(*plan.Alert).ID == "" {
				return fmt.Errorf("%s", failed)
			}
			return nil
		}
	case plan.Source != nil:
		said, work = t("sources.saved"), func() error { _, err := src.SaveSourceRule(*plan.Source); return err }
	case plan.Route != nil:
		said, work = t("notify.routeSaved"), func() error { return src.SaveNotifyRoute(*plan.Route) }
	}
	u.save(work, func(err error) {
		if err != nil {
			p.state, p.problem = proposalOffered, err.Error()
			return
		}
		p.state = proposalApplied
		u.tellAssistant(p, "added")
		u.say(said, kit.StateGood)
		// The page it is on shows it.
		if plan.Alert != nil && u.page == pageAlerts || plan.Route != nil && u.page == pageRouting {
			u.open(u.page)
		}
	})
}

// reviewProposal opens the form a person would have written it in, filled.
func (u *ui) reviewProposal(p *proposal) {
	switch {
	case p.Alert != nil:
		u.open(pageAlerts)
		u.alerts.write(*p.Alert)
	case p.Route != nil:
		u.open(pageRouting)
		u.routing.route = editRoute(*p.Route)
	case p.Filter != nil:
		u.open(pageLogs)
		u.logs.bar.put(&u.logs, *p.Filter)
	case p.Source != nil:
		type answer struct {
			rules     []models.SourceRule
			templates []models.SourceTemplate
		}
		r := *p.Source
		ask(u, func() answer { return answer{u.app.GetSourceRules(), u.app.GetSourceTemplates()} }, func(a answer) {
			u.settings.sources.rules, u.settings.sources.templates = a.rules, a.templates
			u.rule = editRule(r, samplesForRule(u.logs.live.msgs, r), "", "")
		})
	}
}

// fact is one thing a proposal says of itself.
type fact struct{ name, value string }

// facts are everything that would be added, field by field.
func (u *ui) facts(p *proposal) []fact {
	t := u.tr.T
	var out []fact
	add := func(name, value string) {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, fact{t(name), value})
		}
	}
	list := func(s []string) string { return strings.Join(s, ", ") }
	pattern := func(s string, regex bool) string {
		if s != "" && regex {
			return s + " " + t("native.assistant.proposal.regex")
		}
		return s
	}
	upTo := func(s int) string {
		if s < 0 {
			return ""
		}
		label := models.SeverityToLabel(models.Severity(s))
		if s > 0 {
			label += " " + t("alerts.andAbove")
		}
		return label
	}
	switch {
	case p.Alert != nil:
		r := p.Alert
		add("filter.severity", upTo(r.MinSeverity))
		add("alerts.pattern", pattern(r.Pattern, r.UseRegex))
		add("alerts.hostname", r.Hostname)
		add("alerts.appName", r.AppName)
		add("alerts.cooldown", strconv.Itoa(r.Cooldown))
	case p.Source != nil:
		r := p.Source
		add("sources.which", u.whichMessages(*r))
		add("sources.how", u.howRead(*r))
		if r.Format.Mode == models.ImportCustom {
			add("alerts.pattern", r.Format.Pattern)
		}
		f := r.Format
		add("import.timeLayout", f.TimeLayout)
		var fields []string
		for _, one := range [][2]string{{"time", f.JSONTime}, {"level", f.JSONLevel}, {"message", f.JSONMessage}, {"host", f.JSONHost}, {"app", f.JSONApp}} {
			if one[1] != "" {
				fields = append(fields, one[0]+" = "+one[1])
			}
		}
		if len(fields) > 0 {
			out = append(out, fact{"JSON", list(fields)})
		}
	case p.Route != nil:
		m := p.Route.Match
		add("notify.to", list(p.To))
		if m.MaxSeverity != nil {
			add("filter.severity", upTo(*m.MaxSeverity))
		}
		add("notify.hostnames", list(m.Hostnames))
		add("notify.appNames", list(m.AppNames))
		add("notify.sources", list(m.Sources))
		add("notify.pattern", pattern(m.Pattern, m.UseRegex))
		if len(out) == 1 {
			add("sources.which", t("native.assistant.proposal.everyMessage"))
		}
		if p.Route.Stop {
			add("notify.stop", "✓")
		}
	case p.Filter != nil:
		c := p.Filter
		add("filter.severity", upTo(len(c.Severities)-1))
		search := c.Search
		if search != "" && c.SearchMode != "text" {
			search += " (" + strings.ToUpper(c.SearchMode) + ")"
		}
		add("alerts.pattern", search)
		add("filter.hostname", c.Hostname)
		add("filter.appName", c.AppName)
		add("filter.sourceIP", c.SourceIP)
	}
	return out
}

// proposalView is the card.
func (u *ui) proposalView(gtx C, p *proposal) D {
	th, c, t := u.th, u.th.C, u.tr.T
	title, glyph := "newAlert", "alerts"
	switch {
	case p.Source != nil:
		title, glyph = "newSource", "sliders-horizontal"
	case p.Route != nil:
		title, glyph = "newRoute", "routing"
	case p.Filter != nil:
		title, glyph = "newFilter", "search"
	}
	const at = "native.assistant.proposal."
	rows := []layout.Widget{func(gtx C) D {
		return layout.Flex{}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Top: 1, Right: 8}.Layout(gtx, func(gtx C) D { return icon.Layout(gtx, glyph, 14, c.Accent) })
			}),
			layout.Flexed(1, th.Label(13, c.Text, t(at+title, "name", u.shownLabel(p.Name))).Bold().Wrapped(3).Layout))
	}}
	if p.Summary != "" {
		rows = append(rows, th.Label(12.5, c.TextLight, u.shownLabel(p.Summary)).Wrapped(6).Layout)
	}
	var facts []layout.Widget
	for _, f := range u.facts(p) {
		facts = append(facts, func(gtx C) D {
			return layout.Flex{}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					gtx.Constraints.Min.X = gtx.Dp(104)
					gtx.Constraints.Max.X = gtx.Dp(104)
					return th.Label(12, c.Muted, f.name).Wrapped(2).Layout(gtx)
				}),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				// Whole, however long: what is not seen is not agreed to.
				layout.Flexed(1, th.Code(12, c.Text, u.shownLabel(f.value)).Wrapped(0).Layout))
		})
	}
	rows = append(rows, column(4, facts...))
	if p.Tried {
		said := t(at+"tried", "looked", p.Looked, "matched", p.Matched)
		if p.Filter != nil {
			said = t(at+"kept", "count", p.Matched)
		}
		rows = append(rows, th.Label(12, c.Muted, said).Wrapped(3).Layout)
	}
	if p.problem != "" {
		rows = append(rows, u.note(kit.StateWarn, p.problem))
	}
	waits := gtx.Now.Before(p.armed)
	if waits {
		gtx.Execute(op.InvalidateCmd{At: p.armed})
	}
	button := func(click *widget.Clickable, kind kit.ButtonKind, label string, off bool) layout.Widget {
		return th.Button(click, kind, t(at+label)).Smaller().Off(off || waits).Layout
	}
	review, add := "review", "add"
	if p.Filter != nil {
		review, add = "show", "keep"
	}
	switch p.state {
	case proposalApplied:
		said := t(at + "added")
		if p.Filter != nil {
			said = t("filter.filterSaved", "name", u.shownLabel(p.Name))
		}
		rows = append(rows, u.outcome("check", said))
	case proposalDeclined:
		rows = append(rows, u.outcome("x", t(at+"declined")))
	case proposalOpened:
		rows = append(rows, u.outcome("check", t(at+"opened")), button(&p.review, kit.Secondary, review, false))
	default:
		off := p.state == proposalApplying
		rows = append(rows, func(gtx C) D {
			return kit.Flow(gtx, 8, button(&p.apply, kit.Primary, add, off), button(&p.review, kit.Secondary, review, off), button(&p.decline, kit.Tertiary, "decline", off))
		})
	}
	return u.card(column(8, rows...))(gtx)
}

func (u *ui) outcome(glyph, said string) layout.Widget {
	c := u.th.C
	return func(gtx C) D {
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D { return icon.Layout(gtx, glyph, 13, c.Muted) }),
			layout.Rigid(layout.Spacer{Width: 6}.Layout),
			layout.Flexed(1, u.th.Label(12, c.Muted, said).Wrapped(2).Layout))
	}
}
