package native

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/search"
)

// typingPause is how long after the last key a filter being typed is applied:
// each application of it may be a query of the whole history.
const typingPause = 200 * time.Millisecond

// wall is how a date box shows an instant.
const wall = "2006-01-02 15:04"

// filterBar is FilterBar.svelte.
type filterBar struct {
	sevClick widget.Clickable
	ip       widget.Editor
	ipTip    kit.Tip
	host     widget.Editor
	app      widget.Editor
	from, to widget.Editor
	fromTip  kit.Tip
	toTip    kit.Tip
	fromDay  kit.Calendar
	toDay    kit.Calendar
	query    widget.Editor
	mode     string
	modeBtn  widget.Clickable
	modeTip  kit.Tip

	reset     widget.Clickable
	savedBtn  widget.Clickable
	clearLogs widget.Clickable
	clearTip  kit.Tip
	exportBtn widget.Clickable
	importBtn widget.Clickable
	importTip kit.Tip

	typedAt time.Time // when a key was last typed that was not applied

	saved  []savedFilter
	naming bool // the saved filters' dialog is open
	dlg    kit.Dialog
	list   widget.List
	name   widget.Editor
	save   widget.Clickable
	apply  map[string]*widget.Clickable
	remove map[string]*widget.Clickable
}

func (b *filterBar) init(prefs map[string]string) {
	b.mode = search.ModeText
	b.saved = readSavedFilters(prefs)
	b.apply, b.remove = map[string]*widget.Clickable{}, map[string]*widget.Clickable{}
	b.list.Axis = layout.Vertical
	for _, e := range b.editors() {
		e.SingleLine, e.Submit = true, true
	}
	b.name.SingleLine, b.name.Submit = true, true
}

func (b *filterBar) editors() []*widget.Editor {
	return []*widget.Editor{&b.ip, &b.host, &b.app, &b.from, &b.to, &b.query}
}

// typing says whether one of the boxes has the focus.
func (b *filterBar) typing(gtx C) bool {
	return slices.ContainsFunc(b.editors(), func(e *widget.Editor) bool { return gtx.Focused(e) })
}

func (b *filterBar) focusSearch(gtx C) {
	gtx.Execute(key.FocusCmd{Tag: &b.query})
	b.query.SetCaret(b.query.Len(), 0)
}

// readWall is the instant a date box names in zone; to is the end of what is
// typed, its minute or its day, since the filter leaves its end out. An empty
// box is the zero instant.
func readWall(s string, zone *time.Location, to bool) (time.Time, bool) {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "T", " ")), " ")
	if s == "" {
		return time.Time{}, true
	}
	if t, err := time.ParseInLocation(wall, s, zone); err == nil {
		if to {
			t = t.Add(time.Minute)
		}
		return t, true
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, zone); err == nil {
		if to {
			t = t.Add(time.Second)
		}
		return t, true
	}
	if t, err := time.ParseInLocation(time.DateOnly, s, zone); err == nil {
		if to {
			t = t.AddDate(0, 0, 1)
		}
		return t, true
	}
	return time.Time{}, false
}

// shownDate is the minute a date box names, as a clock on the wall says it:
// what its calendar shows. For the end of what is typed, the last minute in it.
func shownDate(s string, to bool) time.Time {
	t, _ := readWall(s, time.UTC, to)
	if to && !t.IsZero() {
		t = t.Add(-time.Second)
	}
	return t.Truncate(time.Minute)
}

// date is the box of a bound, with its calendar.
func (b *filterBar) date(u *ui, to bool) kit.CalendarStyle {
	k, e, name := &b.fromDay, &b.from, "filter.dateFrom"
	if to {
		k, e, name = &b.toDay, &b.to, "filter.dateTo"
	}
	_, ok := readWall(e.Text(), u.zone, to)
	s := u.th.Calendar(k, u.th.Field(e, u.tr.T(name)).Wrong(!ok).Wide(148))
	s.Value, s.Now = shownDate(e.Text(), to), time.Now().In(u.zone)
	if to {
		s.Hour, s.Minute = 23, 59
	}
	locale := u.tr.Locale()
	s.Title = func(t time.Time) string { return i18n.Month(locale, t) }
	s.Days, s.First = i18n.ShortWeekdays(locale), i18n.FirstWeekday(locale)
	s.Today, s.Clear = u.tr.T("native.today"), u.tr.T("native.clearDate")
	return s
}

// picking says whether a calendar is open.
func (b *filterBar) picking() bool { return b.fromDay.IsOpen() || b.toDay.IsOpen() }

func instant(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// criteria is the filter the boxes describe, with what no box shows as f has
// it. A date that is not one bounds nothing, and its box says so.
func (b *filterBar) criteria(f models.FilterCriteria, zone *time.Location) models.FilterCriteria {
	from, _ := readWall(b.from.Text(), zone, false)
	to, _ := readWall(b.to.Text(), zone, true)
	f.SourceIP, f.Hostname, f.AppName = b.ip.Text(), b.host.Text(), b.app.Text()
	f.DateFrom, f.DateTo = instant(from), instant(to)
	f.Search, f.SearchMode = b.query.Text(), b.mode
	return f
}

// show writes a filter that did not come from the boxes into them: a list
// narrowed by something no box shows is a trap.
func (b *filterBar) show(f models.FilterCriteria, zone *time.Location) {
	b.typedAt = time.Time{}
	b.ip.SetText(f.SourceIP)
	b.host.SetText(f.Hostname)
	b.app.SetText(f.AppName)
	b.query.SetText(f.Search)
	b.mode = search.ModeText
	if f.SearchMode != "" {
		b.mode = f.SearchMode
	}
	// Compiled, since a filter saved long ago may hold its dates otherwise.
	bounds := search.CompileFilter(models.FilterCriteria{DateFrom: f.DateFrom, DateTo: f.DateTo})
	date := func(e *widget.Editor, t time.Time, less time.Duration) {
		e.SetText("")
		if !t.IsZero() {
			e.SetText(t.Add(-less).In(zone).Format(wall))
		}
	}
	date(&b.from, bounds.From, 0)
	date(&b.to, bounds.To, time.Minute)
}

// put applies a filter that did not come from the boxes.
func (b *filterBar) put(p *logsPage, f models.FilterCriteria) {
	b.show(f, p.u.zone)
	p.setFilter(f)
}

func (b *filterBar) update(gtx C, p *logsPage) {
	now := false
	for _, to := range []bool{false, true} {
		t, chosen := b.date(p.u, to).Update(gtx)
		if !chosen {
			continue
		}
		e := &b.from
		if to {
			e = &b.to
		}
		e.SetText("")
		if !t.IsZero() {
			e.SetText(t.Format(wall))
		}
		now = true
	}
	for _, e := range b.editors() {
		for {
			ev, ok := e.Update(gtx)
			if !ok {
				break
			}
			switch ev.(type) {
			case widget.ChangeEvent:
				b.typedAt = gtx.Now
			case widget.SubmitEvent:
				b.fromDay.Close()
				b.toDay.Close()
				now = true
			}
		}
	}
	if b.modeBtn.Clicked(gtx) {
		modes := []string{search.ModeText, search.ModeFTS, search.ModeRegex}
		b.mode = modes[(slices.Index(modes, b.mode)+1)%len(modes)]
		now = true
	}
	if !b.typedAt.IsZero() && !now {
		if due := b.typedAt.Add(typingPause); gtx.Now.Before(due) {
			gtx.Execute(op.InvalidateCmd{At: due})
		} else {
			now = true
		}
	}
	if now {
		b.typedAt = time.Time{}
		p.setFilter(b.criteria(p.filter, p.u.zone))
	}
	if b.reset.Clicked(gtx) {
		b.put(p, models.FilterCriteria{})
	}
	if b.sevClick.Clicked(gtx) {
		p.menus.open(p.u, menuSeverity)
	}
	if b.importBtn.Clicked(gtx) {
		p.u.openImport()
	}
	if b.exportBtn.Clicked(gtx) {
		p.menus.open(p.u, menuExport)
	}
	if b.clearLogs.Clicked(gtx) {
		p.clear()
	}
	if b.savedBtn.Clicked(gtx) {
		b.naming = true
	}
	if b.naming {
		b.updateSaved(gtx, p)
	}
}

// layoutFor is the bar over the list of p.
func (b *filterBar) layoutFor(p *logsPage) layout.Widget {
	return func(gtx C) D { return b.layout(gtx, p) }
}

func (b *filterBar) layout(gtx C, p *logsPage) D {
	u, th := p.u, p.u.th
	severity := u.tr.T("filter.severity")
	if n := len(p.filter.Severities); n > 0 {
		severity = u.tr.T("filter.severityCount", "count", n)
	}
	var problem *search.Error
	if strings.TrimSpace(p.filter.Search) != "" {
		plan := search.Compile(p.filter.Search, p.filter.SearchMode)
		problem = plan.Error
	}
	hint := map[string][3]string{
		search.ModeText:  {"filter.searchMessages", "Aa", "filter.modeText"},
		search.ModeFTS:   {"filter.ftsPlaceholder", "FTS", "filter.modeFts"},
		search.ModeRegex: {"filter.regexPlaceholder", ".*", "filter.modeRegex"},
	}[b.mode]
	dates := u.tr.T("native.dateHint")
	date := func(tip *kit.Tip, to bool) layout.Widget {
		box := b.date(u, to)
		if b.picking() {
			return box.Layout // The tip would be over the calendar.
		}
		return u.tipped(tip, box.Field.Placeholder+": "+dates, box.Layout)
	}

	row := []layout.Widget{
		th.Button(&b.sevClick, kit.Tertiary, severity).WithIcon("chevron-down").Smaller().On(len(p.filter.Severities) > 0).Layout,
		u.tipped(&b.ipTip, u.tr.T("filter.sourceIPHint"), th.Field(&b.ip, u.tr.T("filter.sourceIP")).Code().Wide(112).Layout),
		th.Field(&b.host, u.tr.T("filter.hostname")).Wide(105).Layout,
		th.Field(&b.app, u.tr.T("filter.appName")).Wide(105).Layout,
		date(&b.fromTip, false),
		date(&b.toTip, true),
		func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(th.Field(&b.query, u.tr.T(hint[0])).WithIcon("search").Wrong(problem != nil).Wide(190).Layout),
				layout.Rigid(layout.Spacer{Width: 4}.Layout),
				layout.Rigid(u.tipped(&b.modeTip, u.tr.T(hint[2]),
					th.Button(&b.modeBtn, kit.Tertiary, hint[1]).Smaller().On(b.mode != search.ModeText).Layout)),
			)
		},
	}
	if !emptyFilter(p.filter) {
		row = append(row, th.Button(&b.reset, kit.Tertiary, u.tr.T("filter.clearFilters")).WithIcon("x").Smaller().Layout)
	}
	saved := u.tr.T("filter.saved")
	if n := len(b.saved); n > 0 {
		saved += fmt.Sprintf(" (%d)", n)
	}
	row = append(row,
		th.Button(&b.savedBtn, kit.Tertiary, saved).Smaller().Layout,
		u.tipped(&b.clearTip, u.tr.T("filter.clearAllLogs"), th.Button(&b.clearLogs, kit.Tertiary, u.tr.T("filter.clear")).Smaller().Layout),
		th.Button(&b.exportBtn, kit.Tertiary, u.tr.T("filter.export")).WithIcon("chevron-down").Smaller().Layout,
		u.tipped(&b.importTip, u.tr.T("import.title"), th.Button(&b.importBtn, kit.Tertiary, u.tr.T("filter.import")).Smaller().Layout),
	)
	return band(gtx, th.C.Card, layout.Inset{Left: 12, Right: 12, Top: 6, Bottom: 6}, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D { return kit.Flow(gtx, 6, row...) }),
			layout.Rigid(func(gtx C) D {
				if problem == nil {
					return D{}
				}
				// A search that does not compile is not applied: say so, and
				// why.
				reason := u.tr.T("filter.searchError."+problem.Code, "term", problem.Term)
				return layout.Inset{Top: 5}.Layout(gtx,
					th.Label(11, th.C.Bad, u.tr.T("filter.searchNotApplied", "reason", reason)).Wrapped(2).Layout)
			}),
		)
	})
}

func (b *filterBar) updateSaved(gtx C, p *logsPage) {
	if b.dlg.Dismissed(gtx) {
		b.naming = false
	}
	for {
		ev, ok := gtx.Event(key.Filter{Name: key.NameEscape})
		if !ok {
			break
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			b.naming = false
		}
	}
	save := b.save.Clicked(gtx)
	for {
		ev, ok := b.name.Update(gtx)
		if !ok {
			break
		}
		if _, ok := ev.(widget.SubmitEvent); ok {
			save = true
		}
	}
	name := strings.TrimSpace(b.name.Text())
	if save && name != "" && !emptyFilter(p.filter) {
		b.keep(p.u, name, p.filter)
		b.name.SetText("")
	}
	for _, f := range slices.Clone(b.saved) {
		if b.click(b.apply, f.ID).Clicked(gtx) {
			b.put(p, f.Criteria)
			b.naming = false
		}
		if b.click(b.remove, f.ID).Clicked(gtx) {
			b.saved = slices.DeleteFunc(b.saved, func(o savedFilter) bool { return o.ID == f.ID })
			p.u.prefer("saved-filters", savedText(b.saved))
		}
	}
}

// keep saves a filter under a name. Saved again under it, the filter is the
// new one, and first.
func (b *filterBar) keep(u *ui, name string, c models.FilterCriteria) {
	b.saved = slices.DeleteFunc(b.saved, func(f savedFilter) bool { return strings.EqualFold(f.Name, name) })
	f := savedFilter{ID: fmt.Sprintf("f-%x", time.Now().UnixNano()), Name: name, Criteria: c}
	b.saved = append([]savedFilter{f}, b.saved...)
	b.saved = b.saved[:min(len(b.saved), savedFiltersMax)]
	u.prefer("saved-filters", savedText(b.saved))
	u.say(u.tr.T("filter.filterSaved", "name", name), kit.StateGood)
}

func (b *filterBar) click(of map[string]*widget.Clickable, id string) *widget.Clickable {
	if of[id] == nil {
		of[id] = new(widget.Clickable)
	}
	return of[id]
}

// dialog is the filters given a name: applied by a press, taken away, and the
// one in force given one.
func (b *filterBar) dialog(gtx C, p *logsPage) {
	if !b.naming {
		return
	}
	u, th, c := p.u, p.u.th, p.u.th.C
	body := func(gtx C) D {
		return layout.UniformInset(16).Layout(gtx, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					if len(b.saved) == 0 {
						return th.Label(13, c.Muted, u.tr.T("filter.noSavedFilters")).Layout(gtx)
					}
					gtx.Constraints.Max.Y = min(gtx.Constraints.Max.Y, gtx.Dp(300))
					return b.list.Layout(gtx, len(b.saved), func(gtx C, i int) D {
						f := b.saved[i]
						return layout.Inset{Bottom: 6}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									gtx.Constraints.Min.X = gtx.Constraints.Max.X
									return th.Button(b.click(b.apply, f.ID), kit.Secondary, f.Name).Smaller().Layout(gtx)
								}),
								layout.Rigid(layout.Spacer{Width: 6}.Layout),
								layout.Rigid(th.IconButton(b.click(b.remove, f.ID), "x").Layout),
							)
						})
					})
				}),
				layout.Rigid(layout.Spacer{Height: 12}.Layout),
				layout.Rigid(func(gtx C) D {
					empty := emptyFilter(p.filter)
					if empty {
						return th.Label(12, c.Muted, u.tr.T("filter.nothingToSave")).Layout(gtx)
					}
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, th.Field(&b.name, u.tr.T("filter.nameThisFilter")).Layout),
						layout.Rigid(layout.Spacer{Width: 8}.Layout),
						layout.Rigid(th.Button(&b.save, kit.Primary, u.tr.T("filter.saveFilter")).
							Off(strings.TrimSpace(b.name.Text()) == "").Layout),
					)
				}),
			)
		})
	}
	th.Dialog(&b.dlg, u.tr.T("filter.savedHint")).Wide(440).Fitted().Layout(gtx, body, nil)
}
