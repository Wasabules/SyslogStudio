package native

import (
	"slices"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/unit"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/search"
	"SyslogStudio/internal/sources"
)

// sourcesPane is the rules that say how the messages of particular devices are
// read, in the order they are tried, this person's templates, and the stored
// messages read again (SourceRules.svelte, RereadHistory.svelte).
type sourcesPane struct {
	f         form
	rules     []models.SourceRule
	templates []models.SourceTemplate

	reread models.HistoryReread
	of     string // the rule whose addresses are read again, "" for every device
	since  int    // days, 0 for ever
	asked  bool
}

func (p *sourcesPane) enter(u *ui) {
	if !p.asked {
		p.asked, p.since = true, 7
	}
	type answer struct {
		rules     []models.SourceRule
		templates []models.SourceTemplate
		reread    models.HistoryReread
	}
	read(u, func() answer {
		return answer{u.app.GetSourceRules(), u.app.GetSourceTemplates(), u.app.GetHistoryReread()}
	}, func(a answer) { p.rules, p.templates, p.reread = a.rules, a.templates, a.reread })
}

// mine are the templates this person saved: those that come with SyslogStudio
// have no name of their own.
func (p *sourcesPane) mine() []models.SourceTemplate {
	return slices.DeleteFunc(slices.Clone(p.templates), func(t models.SourceTemplate) bool { return t.Name == "" })
}

// templateName is a template's name, in the window's language for one that
// comes with SyslogStudio.
func (u *ui) templateName(t models.SourceTemplate) string {
	if t.Name != "" {
		return t.Name
	}
	return u.tr.T("sources.templates." + t.ID + ".name")
}

// change has the application do something, then lists the rules there are,
// whether it could or not.
func (p *sourcesPane) change(u *ui, work func() error, said func() string) {
	u.save(work, func(err error) {
		if err != nil {
			u.say(err.Error(), kit.StateBad)
		} else if said != nil {
			if s := said(); s != "" {
				u.say(s, kit.StateGood)
			}
		}
		p.enter(u)
	})
}

// rereading takes how the reading again goes, and shows the history again once
// it has changed some of it.
func (p *sourcesPane) rereading(u *ui, r models.HistoryReread) {
	if p.reread.Running && !r.Running && r.Changed > 0 {
		u.historyChanged()
	}
	p.reread = r
}

func (p *sourcesPane) parts(u *ui) []layout.Widget {
	f, t, c := &p.f, u.tr.T, u.th.C
	f.begin()
	mine := p.mine()
	parts := []layout.Widget{
		u.para(t("sources.intro")),
		ends(u.heading(t("sources.rules")), line(6,
			f.small(u, "import", kit.Secondary, t("sources.import"), false, func() { p.importFile(u) }),
			f.small(u, "export", kit.Secondary, t("sources.export"), len(p.rules)+len(mine) == 0, func() { p.export(u) }),
			f.small(u, "add", kit.Primary, t("sources.add"), false, func() {
				u.rule = editRule(emptyRule(), samplesOf(u.logs.live.msgs, nil), "", "")
			}))),
	}
	about := func(name string, more ...string) layout.Widget {
		lines := []layout.Widget{u.th.Label(12, c.Text, name).Bold().Layout}
		for i, s := range more {
			if s != "" && i == 0 && len(more) > 1 {
				lines = append(lines, u.th.Code(11, c.Muted, s).Wrapped(2).Layout)
			} else if s != "" {
				lines = append(lines, u.th.Label(11, c.Muted, s).Wrapped(2).Layout)
			}
		}
		return column(3, lines...)
	}
	for i, r := range p.rules {
		on := r.Enabled
		parts = append(parts, u.card(ends(
			beforeRest(taken(f.tick(u, "on."+r.ID, &on, ""), &on, func(on bool) {
				r.Enabled = on
				p.rules[i] = r
				p.change(u, func() error { _, err := u.app.SaveSourceRule(r); return err }, nil)
			}), 6, faded(!r.Enabled, about(u.masked(r.Name), u.masked(u.whichMessages(r)), u.masked(u.howRead(r))))),
			line(4,
				f.icon(u, "up."+r.ID, "chevron-up", t("sources.up"), i == 0, func() { p.move(u, i, -1) }),
				f.icon(u, "down."+r.ID, "chevron-down", t("sources.down"), i == len(p.rules)-1, func() { p.move(u, i, 1) }),
				f.small(u, "edit."+r.ID, kit.Secondary, t("sources.edit"), false, func() {
					u.rule = editRule(r, samplesForRule(u.logs.live.msgs, r), "", "")
				})))))
	}
	if len(p.rules) == 0 {
		parts = append(parts, u.hint(t("sources.empty")))
	} else {
		parts = append(parts, u.hint(t("sources.order")))
	}

	parts = append(parts, layout.Spacer{Height: 6}.Layout, u.heading(t("sources.myTemplates")), u.hint(t("sources.myTemplatesHint")))
	for _, m := range mine {
		parts = append(parts, u.card(ends(about(m.Name, u.howRead(m.Rule)),
			f.small(u, "forget."+m.ID, kit.Secondary, t("sources.delete"), false, func() {
				p.change(u, func() error { u.app.DeleteSourceTemplate(m.ID); return nil }, func() string { return t("sources.templateDeleted") })
			}))))
	}
	if len(mine) == 0 {
		parts = append(parts, u.hint(t("sources.myTemplatesEmpty")))
	}
	return append(parts, p.again(u)...)
}

// beforeRest is a control of its own width, and beside it one that takes the
// rest of the line.
func beforeRest(first layout.Widget, gap unit.Dp, rest layout.Widget) layout.Widget {
	return func(gtx C) D {
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(first),
			layout.Rigid(layout.Spacer{Width: gap}.Layout),
			layout.Flexed(1, rest))
	}
}

func (p *sourcesPane) move(u *ui, i, by int) {
	j := i + by
	if j < 0 || j >= len(p.rules) {
		return
	}
	p.rules = slices.Clone(p.rules)
	p.rules[i], p.rules[j] = p.rules[j], p.rules[i]
	var ids []string
	for _, r := range p.rules {
		ids = append(ids, r.ID)
	}
	p.change(u, func() error { return u.app.ReorderSourceRules(ids) }, nil)
}

func (p *sourcesPane) export(u *ui) {
	rules, path := p.rules, ""
	p.change(u, func() (err error) { path, err = u.app.ExportSourceRules(rules); return err }, func() string {
		if path == "" { // Cancelled.
			return ""
		}
		return u.tr.T("sources.exported", "path", path)
	})
}

// importFile adds a file's rules after these, turned off: the addresses they
// name are another network's until somebody has looked. Its templates are
// saved already.
func (p *sourcesPane) importFile(u *ui) {
	var file sources.RuleFile
	p.change(u, func() (err error) {
		if file, err = u.app.ReadSourceRulesFile(); err != nil {
			return err
		}
		for _, r := range file.Rules {
			r.ID, r.Enabled = "", false
			if _, err := u.app.SaveSourceRule(r); err != nil {
				return err
			}
		}
		return nil
	}, func() string {
		if len(file.Rules)+len(file.Templates) == 0 {
			return ""
		}
		return u.tr.T("sources.imported", "rules", len(file.Rules), "templates", len(file.Templates))
	})
}

// again is the stored messages read again with the rules as they are now.
func (p *sourcesPane) again(u *ui) []layout.Widget {
	f, t, r := &p.f, u.tr.T, p.reread
	ids, names := []string{""}, []string{t("sources.rereadAll")}
	for _, rule := range p.rules {
		if len(split(strings.Join(rule.Match.Sources, ","))) > 0 {
			ids, names = append(ids, rule.ID), append(names, t("sources.rereadRule", "name", u.masked(rule.Name)))
		}
	}
	if !slices.Contains(ids, p.of) {
		p.of = ""
	}
	act := f.small(u, "reread", kit.Secondary, t("sources.rereadStart"), false, func() {
		var opts models.RereadOptions
		if p.since > 0 {
			opts.Since = time.Now().AddDate(0, 0, -p.since).UTC().Format(time.RFC3339)
		}
		for _, rule := range p.rules {
			if rule.ID == p.of {
				opts.Sources = rule.Match.Sources
			}
		}
		u.do(func() error { return u.app.RereadHistory(opts) }, nil)
	})
	if r.Running {
		act = f.small(u, "reread.stop", kit.Secondary, t("sources.rereadCancel"), false, func() { go u.app.CancelHistoryReread() })
	}
	read, changed := u.number(int(r.Read)), u.number(int(r.Changed))
	var how layout.Widget
	switch {
	case r.Running:
		how = column(6, u.bar(float64(r.Read)/float64(max(1, r.Total)), 5, u.th.C.Accent),
			u.hint(t("sources.rereadRunning", "read", read, "total", u.number(int(r.Total)), "changed", changed)))
	case r.Error != "":
		how = u.note(kit.StateBad, t("sources.rereadFailed", "error", r.Error))
	case r.Cancelled:
		how = u.hint(t("sources.rereadStopped", "read", read, "changed", changed))
	case r.Total > 0:
		how = u.hint(t("sources.rereadDone", "read", read, "changed", changed))
	}
	return []layout.Widget{
		layout.Spacer{Height: 6}.Layout,
		u.heading(t("sources.rereadTitle")),
		u.hint(t("sources.rereadIntro")),
		u.labelled(t("sources.rereadWhich"), pick(f, u, "reread.which", &p.of, ids, names, 340)),
		u.labelled(t("sources.rereadSince"), pick(f, u, "reread.since", &p.since, []int{1, 7, 30, 0},
			[]string{t("sources.rereadDay"), t("sources.rereadWeek"), t("sources.rereadMonth"), t("sources.rereadEver")}, 200)),
		u.labelled("", line(0, act)),
		how,
	}
}

// whichMessages is what a rule matches, as one line.
func (u *ui) whichMessages(r models.SourceRule) string {
	m := r.Match
	var on []string
	for _, list := range [][]string{m.Sources, m.MACs, m.Hostnames, m.AppNames} {
		if len(list) > 0 {
			on = append(on, strings.Join(list, ", "))
		}
	}
	if m.Pattern != "" {
		on = append(on, "/"+m.Pattern+"/")
	}
	return strings.Join(on, " · ")
}

// howRead is what a rule does, as one line.
func (u *ui) howRead(r models.SourceRule) string {
	t := u.tr.T
	var does []string
	add := func(is bool, s string) {
		if is {
			does = append(does, s)
		}
	}
	add(r.Format.Mode != "" && r.Format.Mode != models.ImportAuto, t(formatOf(r.Format).label))
	add(r.Format.Timezone != "", r.Format.Timezone)
	switch {
	case r.NoHostname:
		add(true, t("sources.sumNoHost"))
	case r.HostnameFromSource:
		add(true, t("sources.sumHostSource"))
	case r.Hostname != "":
		add(true, t("sources.sumHost", "host", r.Hostname))
	}
	add(r.AppName != "", t("sources.sumApp", "app", r.AppName))
	add(r.LevelFrom == models.LevelFromPriority, t("sources.levelPriority"))
	add(r.LevelFrom == models.LevelFromMessage, t("sources.levelMessage"))
	add(r.ArrivalTime, t("sources.sumArrival"))
	add(r.Encoding != "", r.Encoding)
	if len(does) == 0 {
		return t("sources.sumNothing")
	}
	return strings.Join(does, " · ")
}

func emptyRule() models.SourceRule {
	return models.SourceRule{Enabled: true, Format: models.ImportFormat{Mode: models.ImportAuto}}
}

// ruleForAddress is a new rule for a device, named after it.
func ruleForAddress(address, hostname string) models.SourceRule {
	r := emptyRule()
	r.Match.Sources, r.Name = []string{address}, address
	if hostname != "" && hostname != address {
		r.Name = hostname + " (" + address + ")"
	}
	return r
}

// namesDevice says whether a rule names a device, by its address or its MAC,
// as the engine reads them.
func namesDevice(r models.SourceRule, address, mac string) bool {
	list := split(strings.Join(r.Match.Sources, ","))
	if len(list) > 0 && search.MatchAddresses(search.CompileAddresses(list), address) {
		return true
	}
	return mac != "" && slices.ContainsFunc(r.Match.MACs, func(e string) bool {
		e = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(e)), "-", ":")
		if strings.ContainsAny(e, "*?") {
			return search.Glob(e, mac)
		}
		plain := strings.NewReplacer(":", "", ".", "")
		return e != "" && plain.Replace(e) == plain.Replace(mac)
	})
}

// ruleFor is the rule that already reads a device: the first in order, one
// turned off only when none is on. A range or a pattern counts: a new rule for
// one of its devices, added after it, would never be reached.
func ruleFor(rules []models.SourceRule, address, mac string) (models.SourceRule, bool) {
	var off *models.SourceRule
	for i, r := range rules {
		if !namesDevice(r, address, mac) {
			continue
		}
		if r.Enabled {
			return r, true
		}
		if off == nil {
			off = &rules[i]
		}
	}
	if off != nil {
		return *off, true
	}
	return models.SourceRule{}, false
}

// samplesMax is how many messages a rule is tried on.
const samplesMax = 60

func sampleOf(m *models.SyslogMessage) models.SourceSample {
	return models.SourceSample{Raw: m.RawMessage, SourceIP: m.SourceIP, Protocol: m.Protocol}
}

// samplesOf are the messages to try a rule on: the one it was opened from,
// then the latest from the same address, or from any. A line imported did not
// arrive from a device, and is left out.
func samplesOf(msgs []*models.SyslogMessage, first *models.SyslogMessage) []models.SourceSample {
	var out []models.SourceSample
	if first != nil {
		out = append(out, sampleOf(first))
	}
	for _, m := range slices.Backward(msgs) {
		if len(out) == samplesMax {
			break
		}
		if m.Protocol == "file" || first != nil && (m.ID == first.ID || m.SourceIP != first.SourceIP) {
			continue
		}
		out = append(out, sampleOf(m))
	}
	return out
}

// samplesForRule are the latest messages from the addresses a rule names, when
// it names some that sent any; the latest of all otherwise, and the preview
// shows which of them it matches.
func samplesForRule(msgs []*models.SyslogMessage, r models.SourceRule) []models.SourceSample {
	list := split(strings.Join(r.Match.Sources, ","))
	if len(list) == 0 {
		return samplesOf(msgs, nil)
	}
	named := search.CompileAddresses(list)
	var out []models.SourceSample
	for _, m := range slices.Backward(msgs) {
		if len(out) == samplesMax {
			break
		}
		if m.Protocol != "file" && search.MatchAddresses(named, m.SourceIP) {
			out = append(out, sampleOf(m))
		}
	}
	if len(out) == 0 {
		return samplesOf(msgs, nil)
	}
	return out
}

// readDevice opens the rule that reads the device a message came from, or a
// new one for it.
func (u *ui) readDevice(m *models.SyslogMessage) {
	type answer struct {
		rules     []models.SourceRule
		templates []models.SourceTemplate
	}
	ask(u, func() answer { return answer{u.app.GetSourceRules(), u.app.GetSourceTemplates()} }, func(a answer) {
		u.settings.sources.rules, u.settings.sources.templates = a.rules, a.templates
		r, ok := ruleFor(a.rules, m.SourceIP, "")
		if !ok {
			r = ruleForAddress(m.SourceIP, m.Hostname)
		}
		u.rule = editRule(r, samplesOf(u.logs.live.msgs, m), "", "")
	})
}
