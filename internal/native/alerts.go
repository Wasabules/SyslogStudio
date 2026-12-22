package native

import (
	"image/color"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gioui.org/io/pointer"
	"gioui.org/io/semantic"
	"gioui.org/layout"
	"gioui.org/op/paint"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// alertsKept is how many past alerts the page holds, as the webview does.
const alertsKept = 500

// alertsPage is AlertConfig.svelte: the rules, the form of the one being
// written, and what they raised.
type alertsPage struct {
	list    widget.List
	rules   []models.AlertRule
	history []models.AlertEvent
	// since is what was raised since the history was asked for.
	since []models.AlertEvent

	add, clear widget.Clickable
	toggle     clicks
	edit       clicks
	remove     clicks

	form struct {
		open              bool
		rule              models.AlertRule // the one edited, its ID empty for a new one
		name, pattern     widget.Editor
		host, app         widget.Editor
		cooldown          widget.Editor
		regex             widget.Clickable
		regexTip          kit.Tip
		severity          kit.Select // 0 is any, then the severities
		save, cancel      widget.Clickable
		saving, regexMode bool
	}
}

func (p *alertsPage) enter(u *ui) {
	read(u, u.app.GetAlertRules, func(rules []models.AlertRule) { p.rules = rules })
	p.since = nil
	read(u, u.app.GetAlertHistory, func(h []models.AlertEvent) {
		p.history = lastOf(joined(h, p.since, func(e models.AlertEvent) string { return e.ID }), alertsKept)
	})
}

// raised takes alerts as they are raised.
func (p *alertsPage) raised(events []models.AlertEvent) {
	p.history = lastOf(append(p.history, events...), alertsKept)
	p.since = lastOf(append(p.since, events...), alertsKept)
}

// joined is a list as it was read, and what arrived while it was: an answer
// may have been made before that, or after, and then holds it already.
func joined[T any](read, since []T, key func(T) string) []T {
	for _, e := range since {
		if !slices.ContainsFunc(read, func(o T) bool { return key(o) == key(e) }) {
			read = append(read, e)
		}
	}
	return read
}

func lastOf[T any](s []T, n int) []T { return s[max(0, len(s)-n):] }

// write opens the form on a rule: one there is, or a new one, as a message of
// the log sketches it.
func (p *alertsPage) write(r models.AlertRule) {
	f := &p.form
	f.open, f.saving, f.rule, f.regexMode = true, false, r, r.UseRegex
	f.name.SetText(r.Name)
	f.pattern.SetText(r.Pattern)
	f.host.SetText(r.Hostname)
	f.app.SetText(r.AppName)
	f.cooldown.SetText(strconv.Itoa(r.Cooldown))
	f.severity.Selected = min(max(r.MinSeverity, -1), 7) + 1
	p.list.ScrollTo(0)
}

// newRule is a rule nothing is written of yet.
func newRule() models.AlertRule {
	return models.AlertRule{Enabled: true, MinSeverity: -1, Cooldown: 60}
}

// ruleOf sketches a rule from a message: its first words rather than all of
// them, which would never match twice, carrying ids and counters of its own.
func ruleOf(m *models.SyslogMessage) models.AlertRule {
	r := newRule()
	words := strings.Fields(m.Message)
	r.Pattern = strings.Join(words[:min(6, len(words))], " ")
	var name []string
	for _, s := range []string{m.AppName, m.Hostname} {
		if s != "" {
			name = append(name, s)
		}
	}
	if r.Name = strings.Join(name, " on "); r.Name == "" {
		r.Name = m.SeverityLabel
	}
	r.MinSeverity, r.Hostname, r.AppName = int(m.Severity), m.Hostname, m.AppName
	return r
}

// written is the rule the form describes, and whether it can be saved.
func (p *alertsPage) written() (models.AlertRule, bool) {
	f := &p.form
	r := f.rule
	r.Name, r.Pattern, r.UseRegex = f.name.Text(), f.pattern.Text(), f.regexMode
	r.Hostname, r.AppName, r.MinSeverity = f.host.Text(), f.app.Text(), f.severity.Selected-1
	cooldown, ok := figure(&f.cooldown, 0, 3600)
	r.Cooldown = cooldown
	return r, ok && p.patternReads()
}

// patternReads is false for a regular expression that does not compile: the
// engine would keep the rule, and it would never match.
func (p *alertsPage) patternReads() bool {
	if !p.form.regexMode {
		return true
	}
	_, err := regexp.Compile(p.form.pattern.Text())
	return err == nil
}

func (p *alertsPage) update(gtx C, u *ui) {
	f := &p.form
	if p.add.Clicked(gtx) {
		p.write(newRule())
	}
	if p.clear.Clicked(gtx) {
		p.history, p.since = nil, nil
		u.saves.add(u.app.ClearAlertHistory)
	}
	for i, r := range p.rules {
		if p.toggle.of(r.ID).Clicked(gtx) {
			r.Enabled = !r.Enabled
			p.rules[i] = r
			p.keep(u, func() bool { return u.app.UpdateAlertRule(r) }, "alerts.toggleFailed")
		}
		if p.edit.of(r.ID).Clicked(gtx) {
			p.write(r)
		}
		if p.remove.of(r.ID).Clicked(gtx) {
			p.rules = slices.DeleteFunc(slices.Clone(p.rules), func(o models.AlertRule) bool { return o.ID == r.ID })
			p.keep(u, func() bool { return u.app.DeleteAlertRule(r.ID) }, "alerts.deleteFailed")
			break
		}
	}
	if !f.open {
		return
	}
	digits(&f.cooldown, 4)
	f.severity.Update(gtx, 9)
	if f.regex.Clicked(gtx) {
		f.regexMode = !f.regexMode
	}
	enter, _ := submitted(gtx, &f.name, &f.pattern, &f.host, &f.app, &f.cooldown)
	if f.cancel.Clicked(gtx) || u.escaped(gtx, nil) {
		f.open = false
	}
	if r, ok := p.written(); (f.save.Clicked(gtx) || enter) && ok && !f.saving && f.open {
		f.saving = true
		done := false
		u.save(func() error {
			if r.ID != "" {
				done = u.app.UpdateAlertRule(r)
			} else {
				done = u.app.AddAlertRule(r).ID != ""
			}
			return nil
		}, func(error) {
			f.saving = false
			if !done {
				u.say(u.tr.T("alerts.saveFailed"), kit.StateBad)
				return
			}
			f.open = false
			u.say(u.tr.T("alerts.ruleSaved"), kit.StateGood)
			p.enter(u)
		})
	}
}

// keep has the application make a change the page already shows, and shows what
// there is when it could not.
func (p *alertsPage) keep(u *ui, change func() bool, failed string) {
	u.saves.add(func() {
		if change() {
			return
		}
		u.box.post(func() {
			u.say(u.tr.T(failed), kit.StateBad)
			p.enter(u)
		})
	})
}

func (p *alertsPage) layout(gtx C, u *ui) D {
	p.update(gtx, u)
	th := u.th
	parts := []layout.Widget{
		ends(u.heading(u.tr.T("alerts.rules")),
			th.Button(&p.add, kit.Primary, "+ "+u.tr.T("alerts.addRule")).Smaller().Layout),
		orNil(p.form.open, p.writing(u)),
	}
	for _, r := range p.rules {
		parts = append(parts, p.rule(u, r))
	}
	if len(p.rules) == 0 {
		parts = append(parts, u.empty(u.tr.T("alerts.noRules")))
	}
	history := u.heading(u.tr.T("alerts.history"))
	if len(p.history) > 0 {
		history = ends(history, th.Button(&p.clear, kit.Ghost, u.tr.T("alerts.clearHistory")).Smaller().Layout)
	}
	parts = append(parts, layout.Spacer{Height: 8}.Layout, history)
	for i := len(p.history) - 1; i >= 0; i-- {
		parts = append(parts, p.event(u, &p.history[i]))
	}
	if len(p.history) == 0 {
		parts = append(parts, u.empty(u.tr.T("alerts.noAlerts")))
	}
	return u.scrolled(gtx, &p.list, 5, parts)
}

func (p *alertsPage) writing(u *ui) layout.Widget {
	f, th := &p.form, u.th
	severities := []string{u.tr.T("alerts.anySeverity")}
	for s := range models.Severity(8) {
		severities = append(severities, models.SeverityToLabel(s)+" ("+u.tr.T("alerts.andAbove")+")")
	}
	optional := u.tr.T("alerts.optional")
	_, cooldown := figure(&f.cooldown, 0, 3600)
	_, ok := p.written()
	return u.card(column(8,
		u.labelled(u.tr.T("alerts.ruleName"), th.Field(&f.name, u.tr.T("alerts.ruleNamePlaceholder")).Layout),
		u.labelled(u.tr.T("alerts.pattern"), func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Flexed(1, th.Field(&f.pattern, u.tr.T("alerts.patternPlaceholder")).Wrong(!p.patternReads()).Layout),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(u.tipped(&f.regexTip, u.tr.T("filter.modeRegex"), th.Button(&f.regex, kit.Tertiary, ".*").Smaller().On(f.regexMode).Layout)),
			)
		}),
		u.labelled(u.tr.T("alerts.minSeverity"), th.Select(&f.severity, severities...).Wide(260).Layout),
		u.labelled(u.tr.T("alerts.hostname"), th.Field(&f.host, optional).Layout),
		u.labelled(u.tr.T("alerts.appName"), th.Field(&f.app, optional).Layout),
		u.labelled(u.tr.T("alerts.cooldown"), th.Field(&f.cooldown, "").Wrong(!cooldown).Wide(90).Layout),
		atRight(line(8,
			th.Button(&f.cancel, kit.Secondary, u.tr.T("alerts.cancel")).Smaller().Layout,
			th.Button(&f.save, kit.Primary, u.tr.T("alerts.save")).Smaller().Off(!ok || f.saving).Layout)),
	))
}

func (p *alertsPage) rule(u *ui, r models.AlertRule) layout.Widget {
	c, th := u.th.C, u.th
	return func(gtx C) D {
		col, tip := c.Good, "alerts.disable"
		if !r.Enabled {
			col, tip = c.Muted, "alerts.enable"
		}
		about := []layout.Widget{
			onOff(u, p.toggle.of(r.ID), col, u.tr.T(tip)),
			th.Label(12, c.Text, r.Name).Bold().Layout,
		}
		if r.Pattern != "" {
			kind := `"" `
			if r.UseRegex {
				kind = "/./ "
			}
			about = append(about, u.chip(kind+r.Pattern, c.Muted))
		}
		if r.MinSeverity >= 0 {
			about = append(about, u.chip("≤ "+models.SeverityToLabel(models.Severity(r.MinSeverity)), c.Warn))
		}
		return u.card(ends(
			func(gtx C) D {
				if !r.Enabled {
					defer paint.PushOpacity(gtx.Ops, 0.5).Pop()
				}
				return line(8, about...)(gtx)
			},
			line(4,
				th.Button(p.edit.of(r.ID), kit.Ghost, u.tr.T("alerts.edit")).Smaller().Layout,
				th.IconButton(p.remove.of(r.ID), "x").Layout)))(gtx)
	}
}

// onOff is a lamp that switches what it is the lamp of.
func onOff(u *ui, click *widget.Clickable, col color.NRGBA, name string) layout.Widget {
	return func(gtx C) D {
		return click.Layout(gtx, func(gtx C) D {
			semantic.LabelOp(name).Add(gtx.Ops)
			pointer.CursorPointer.Add(gtx.Ops)
			return layout.UniformInset(4).Layout(gtx, func(gtx C) D { return lamp(gtx, col, 10) })
		})
	}
}

func (p *alertsPage) event(u *ui, e *models.AlertEvent) layout.Widget {
	c, th := u.th.C, u.th
	return func(gtx C) D {
		msg := e.Message
		if u.anonymous {
			msg = u.masks.TextFrom(e.Hostname, msg)
		}
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(th.Code(11, c.Muted, e.Timestamp.In(u.zone).Format("15:04:05")).Layout),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Rigid(th.Label(11, c.Warn, e.RuleName).Bold().Layout),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Rigid(th.Label(11, c.TextLight, e.Severity).Layout),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Flexed(1, th.Label(11, c.Text, oneLine(msg)).Layout),
		)
	}
}
