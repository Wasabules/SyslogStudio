package native

import (
	"image"
	"regexp"
	"slices"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// ruleEditor is a source rule being written (SourceRuleEditor.svelte): which
// messages, how they are read, what is corrected — read again at every change
// with the device's own latest messages, before anything is saved.
type ruleEditor struct {
	dlg  kit.Dialog
	list widget.List
	f    form
	r    models.SourceRule
	// host is where the hostname comes from: sent, none, source or fixed.
	host    string
	samples []models.SourceSample
	opened  []string // the addresses it opened with, whose samples it has

	trials  []models.SourceTrial
	problem string
	busy    bool
	// due is when what was changed is to be tried, zero when nothing was;
	// asked numbers the tries, so that a late answer is left out.
	due   time.Time
	asked int

	template       string // the one it started from
	vendor, advice string // a template the device's maker suggests
	naming         templateNaming

	// mac is the MAC of the one address the rule names, which it could name
	// instead, and macOf the address asked about.
	mac, macOf string
}

func editRule(r models.SourceRule, samples []models.SourceSample, vendor, advice string) *ruleEditor {
	r.Match.Sources, r.Match.MACs = slices.Clone(r.Match.Sources), slices.Clone(r.Match.MACs)
	r.Match.Hostnames, r.Match.AppNames = slices.Clone(r.Match.Hostnames), slices.Clone(r.Match.AppNames)
	if r.Format.Mode == "" {
		r.Format.Mode = models.ImportAuto
	}
	return &ruleEditor{r: r, host: hostOf(r), samples: samples, opened: r.Match.Sources,
		vendor: vendor, advice: advice, due: time.Now()}
}

func hostOf(r models.SourceRule) string {
	switch {
	case r.NoHostname:
		return "none"
	case r.HostnameFromSource:
		return "source"
	case r.Hostname != "":
		return "fixed"
	}
	return "sent"
}

// written is the rule as the form has it.
func (e *ruleEditor) written() models.SourceRule {
	r := e.r
	r.Match.Pattern = strings.TrimSpace(r.Match.Pattern)
	r.Hostname = strings.TrimSpace(r.Hostname)
	if e.host != "fixed" {
		r.Hostname = ""
	}
	r.HostnameFromSource, r.NoHostname = e.host == "source", e.host == "none"
	return r
}

// start reads as a template does, keeping the rule's name, whether it is on
// and the devices it names.
func (e *ruleEditor) start(u *ui, id string) {
	for _, t := range u.settings.sources.templates {
		if t.ID != id {
			continue
		}
		r := t.Rule
		r.ID, r.Name, r.Enabled, r.Match = e.r.ID, e.r.Name, e.r.Enabled, e.r.Match
		if r.Format.Mode == "" {
			r.Format.Mode = models.ImportAuto
		}
		e.r, e.host, e.template = r, hostOf(r), id
		e.due = time.Now()
	}
}

// tryAfter is how long after the last change the samples are read again.
const tryAfter = 250 * time.Millisecond

func (e *ruleEditor) try(gtx C, u *ui) {
	if e.f.changed() {
		e.due = gtx.Now.Add(tryAfter)
	}
	if e.due.IsZero() {
		return
	}
	if gtx.Now.Before(e.due) {
		gtx.Execute(op.InvalidateCmd{At: e.due})
		return
	}
	e.due = time.Time{}
	e.lookUp(u)
	r := e.written()
	if !slices.Equal(r.Match.Sources, e.opened) {
		e.samples = samplesForRule(u.logs.live.msgs, r)
	}
	e.asked++
	samples, turn := e.samples, e.asked
	type answer struct {
		trials []models.SourceTrial
		err    error
	}
	ask(u, func() (a answer) {
		if len(samples) > 0 {
			a.trials, a.err = u.app.TrySourceRule(r, samples)
		}
		return a
	}, func(a answer) {
		switch {
		case turn != e.asked:
		case a.err != nil:
			// The last good preview stays: blanking it at every key would hide
			// the very thing being adjusted.
			e.problem = a.err.Error()
		default:
			e.trials, e.problem = a.trials, ""
		}
	})
}

// lookUp asks for the MAC of the one address the rule names: naming it instead
// follows the device when its address changes.
func (e *ruleEditor) lookUp(u *ui) {
	one := ""
	if s := e.r.Match.Sources; len(s) == 1 && !strings.ContainsAny(s[0], "*?/") {
		one = s[0]
	}
	if one == e.macOf {
		return
	}
	e.mac, e.macOf = "", one
	if one == "" {
		return
	}
	ask(u, func() models.AddressInfo { return u.app.LookupAddress(one) }, func(a models.AddressInfo) {
		if e.macOf == one && !a.ThisMachine {
			e.mac = a.MAC
		}
	})
}

func (e *ruleEditor) layout(gtx C, u *ui) bool {
	e.try(gtx, u)
	f, t, r, c := &e.f, u.tr.T, &e.r, u.th.C
	f.begin()
	closed := false

	parts := []layout.Widget{u.para(t("sources.lead"))}
	if e.advice != "" && e.template == "" {
		parts = append(parts, u.note(kit.StateValue,
			t("sources.suggestTemplate", "vendor", e.vendor, "template", t("sources.templates."+e.advice+".name")),
			f.small(u, "advice", kit.Secondary, t("sources.suggestUse"), false, func() { e.start(u, e.advice) })))
	}
	parts = append(parts,
		u.labelled(t("sources.name"), f.text(u, "name", &r.Name, "")),
		u.labelled(t("sources.enabled"), f.tick(u, "enabled", &r.Enabled, "")))
	if all := u.settings.sources.templates; len(all) > 0 {
		ids, names := []string{""}, []string{t("sources.tplChoose")}
		for _, own := range []bool{false, true} {
			for _, tpl := range all {
				if (tpl.Name != "") == own {
					ids, names = append(ids, tpl.ID), append(names, u.templateName(tpl))
				}
			}
		}
		parts = append(parts, u.labelled(t("sources.tplStart"),
			taken(pick(f, u, "template", &e.template, ids, names, 340), &e.template, func(id string) { e.start(u, id) })))
		if key := "sources.templates." + e.template + ".hint"; e.template != "" && u.tr.Has(key) {
			parts = append(parts, u.labelled("", u.hint(t(key))))
		}
	}

	_, bad := regexp.Compile(strings.TrimSpace(r.Match.Pattern))
	parts = append(parts,
		u.heading(t("sources.which")),
		u.labelled(t("sources.sources"), f.list(u, "sources", &r.Match.Sources, "10.0.0.9, 10.0.1.0/24, 10.0.2.*", coded())),
		u.labelled("", u.hint(t("sources.sourcesHint"))),
		u.labelled(t("sources.macs"), f.list(u, "macs", &r.Match.MACs, "aa:bb:cc:dd:ee:ff, 04:03:12:*", coded())),
		u.labelled("", u.hint(t("sources.macsHint"))),
	)
	if e.mac != "" && len(r.Match.MACs) == 0 {
		shown := e.mac
		if u.anonymous {
			shown = u.masks.MAC(shown)
		}
		parts = append(parts, u.labelled("", line(0, f.small(u, "usemac", kit.Tertiary, t("sources.useMac", "mac", shown), false, func() {
			r.Match.MACs, r.Match.Sources = []string{e.mac}, nil
			f.touched = true
		}))))
	}
	parts = append(parts,
		u.labelled(t("sources.hostnames"), f.list(u, "hostnames", &r.Match.Hostnames, "fw-*", coded())),
		u.labelled(t("sources.appNames"), f.list(u, "apps", &r.Match.AppNames, "", coded())),
		u.labelled(t("sources.pattern"), f.text(u, "pattern", &r.Match.Pattern, `devname="FGT`, coded(), wrong(bad != nil))),
		u.labelled("", u.hint(t("sources.patternHint"))),
		u.heading(t("sources.how")),
	)
	parts = append(parts, u.formatFields(f, &r.Format, false, nil)...)
	host := pick(f, u, "host", &e.host, []string{"sent", "none", "source", "fixed"},
		[]string{t("sources.hostSent"), t("sources.hostNone"), t("sources.hostSource"), t("sources.hostFixed")}, 320)
	if e.host == "fixed" {
		host = line(8, host, fixed(200, f.text(u, "hostname", &r.Hostname, "")))
	}
	parts = append(parts,
		u.labelled("", u.hint(t("sources.howHint"))),
		u.heading(t("sources.corrections")),
		u.labelled(t("sources.host"), host),
		u.labelled(t("sources.app"), f.text(u, "app", &r.AppName, t("sources.appSent"), wide(320))),
		u.labelled(t("sources.level"), pick(f, u, "level", &r.LevelFrom,
			[]string{models.LevelFromAuto, models.LevelFromPriority, models.LevelFromMessage},
			[]string{t("sources.levelAuto"), t("sources.levelPriority"), t("sources.levelMessage")}, 420)),
		u.labelled(t("sources.encoding"), pick(f, u, "encoding", &r.Encoding,
			[]string{models.EncodingUTF8, models.EncodingWindows1252, models.EncodingLatin1, models.EncodingLatin9},
			[]string{"UTF-8", "Windows-1252", "ISO-8859-1 (Latin-1)", "ISO-8859-15 (Latin-9)"}, 260)),
		f.tick(u, "arrival", &r.ArrivalTime, t("sources.arrival")),
		u.heading(t("sources.preview")),
	)
	parts = append(parts, e.preview(u)...)

	off := e.busy || !f.reads()
	save := func() {
		e.busy = true
		out := e.written()
		u.do(func() error { _, err := u.app.SaveSourceRule(out); return err }, func(err error) {
			e.busy = false
			if err != nil {
				e.problem = err.Error()
				return
			}
			u.say(t("sources.saved"), kit.StateGood)
			e.done(u)
		})
	}
	left := []layout.Widget{e.naming.layout(u, func() models.SourceRule { return e.written() })}
	if r.ID != "" && !e.naming.on {
		left = append([]layout.Widget{f.big(u, "delete", kit.Danger, t("sources.delete"), e.busy, func() {
			e.busy = true
			u.do(func() error { u.app.DeleteSourceRule(r.ID); return nil }, func(error) {
				u.say(t("sources.deleted"), kit.StateGood)
				e.done(u)
			})
		})}, left...)
	}
	actions := column(8,
		orNil(e.problem != "", u.th.Label(12, c.Bad, e.problem).Wrapped(3).Layout),
		ends(line(8, left...), line(8,
			f.big(u, "cancel", kit.Secondary, t("sources.cancel"), e.busy, func() { closed = true }),
			f.big(u, "save", kit.Primary, t("sources.save"), off, save))))
	title := "sources.newTitle"
	if r.ID != "" {
		title = "sources.editTitle"
	}
	return u.modal(gtx, &e.dlg, t(title), 860, &e.list, parts, actions) || closed
}

// done closes it, and lists the rules again.
func (e *ruleEditor) done(u *ui) {
	if u.rule == e {
		u.rule = nil
	}
	u.settings.sources.enter(u)
}

// trialsShown is how many of the samples matched are shown; the count is of
// them all.
const trialsShown = 8

func (e *ruleEditor) preview(u *ui) []layout.Widget {
	t := u.tr.T
	if len(e.samples) == 0 {
		return []layout.Widget{u.hint(t("sources.noSamples"))}
	}
	matched := 0
	var parts []layout.Widget
	for i := range e.trials {
		if !e.trials[i].Matched {
			continue
		}
		if matched++; matched <= trialsShown {
			parts = append(parts, e.trial(u, &e.trials[i]))
		}
	}
	if len(e.trials) > 0 && matched == 0 {
		parts = append(parts, u.hint(t("sources.previewNone")))
	}
	return append([]layout.Widget{u.hint(t("sources.previewCount", "matched", matched, "total", len(e.trials)))}, parts...)
}

// trial is a sample as it arrived, and under it its fields as the rule reads
// them, each over what it would be without the rule where that differs.
func (e *ruleEditor) trial(u *ui, tr *models.SourceTrial) layout.Widget {
	c := u.th.C
	before, after := u.logs.displayed(&tr.Before), u.logs.displayed(&tr.After)
	field := func(is, was string) layout.Widget {
		if is == "" {
			is = "—"
		}
		if was == "" {
			was = "—"
		}
		return column(2, u.th.Label(11, c.Text, oneLine(is)).Layout, orNil(is != was, struck(u, was)))
	}
	level := func(gtx C) D { return u.logs.severity(gtx, &after) }
	return u.card(column(6,
		u.th.Code(11, c.Muted, oneLine(after.RawMessage)).Layout,
		func(gtx C) D {
			gap := layout.Rigid(layout.Spacer{Width: 8}.Layout)
			return layout.Flex{}.Layout(gtx,
				layout.Rigid(fixed(84, column(2, level, orNil(before.SeverityLabel != after.SeverityLabel, struck(u, before.SeverityLabel))))), gap,
				layout.Rigid(fixed(130, field(u.at(after.Timestamp), u.at(before.Timestamp)))), gap,
				layout.Rigid(fixed(110, field(after.Hostname, before.Hostname))), gap,
				layout.Rigid(fixed(90, field(after.AppName, before.AppName))), gap,
				layout.Flexed(1, field(after.Message, before.Message)),
			)
		}))
}

// struck is a text with a line through it.
func struck(u *ui, s string) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min = image.Point{}
		d := u.th.Label(10, u.th.C.Muted, oneLine(s)).Layout(gtx)
		y := d.Size.Y * 11 / 20
		paint.FillShape(gtx.Ops, u.th.C.Muted, clip.Rect{Min: image.Pt(0, y), Max: image.Pt(d.Size.X, y+gtx.Dp(1))}.Op())
		return d
	}
}

// templateNaming is "Save as a template…" (SaveTemplate.svelte): a way of
// reading kept under a name of one's own, without the devices it is for.
type templateNaming struct {
	f    form
	on   bool
	name string
	busy bool
}

func (n *templateNaming) layout(u *ui, made func() models.SourceRule) layout.Widget {
	n.f.begin()
	t := u.tr.T
	if !n.on {
		return n.f.big(u, "open", kit.Secondary, t("sources.saveTemplate"), false, func() { n.on, n.name = true, "" })
	}
	save := func() {
		n.busy = true
		tpl := models.SourceTemplate{Name: strings.TrimSpace(n.name), Rule: made()}
		u.do(func() error { _, err := u.app.SaveSourceTemplate(tpl); return err }, func(err error) {
			n.busy = false
			if err != nil {
				u.say(err.Error(), kit.StateBad)
				return
			}
			n.on = false
			u.say(t("sources.templateSaved"), kit.StateGood)
			u.settings.sources.enter(u)
		})
	}
	off := n.busy || strings.TrimSpace(n.name) == ""
	name := n.f.text(u, "name", &n.name, t("sources.templateName"))
	return line(6,
		fixed(200, func(gtx C) D {
			d := name(gtx)
			if n.f.submitted() && !off {
				save()
			}
			return d
		}),
		n.f.big(u, "save", kit.Secondary, t("sources.save"), off, save),
		n.f.big(u, "cancel", kit.Ghost, t("sources.cancel"), n.busy, func() { n.on = false }))
}
