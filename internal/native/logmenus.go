package native

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"gioui.org/io/clipboard"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

type menuKind int

const (
	menuSeverity menuKind = iota
	menuExport
	menuHeader
	menuRow
)

// aroundLine is how far on either side of a message its surroundings go.
const aroundLine = 5 * time.Minute

// exportFormats are EXPORT_FORMATS: what the application calls each, and its
// name.
var exportFormats = []struct{ id, title string }{
	{"csv", "filter.fmt_csv"}, {"txt", "filter.fmt_txt"}, {"ndjson", "filter.fmt_ndjson"},
	{"rfc5424", "filter.fmt_rfc5424"}, {"rfc3164", "filter.fmt_rfc3164"}, {"html", "filter.fmt_html"},
}

// logMenus is the page's menus, one open at a time.
type logMenus struct {
	menu kit.Menu
	kind menuKind
	col  int
	msg  *models.SyslogMessage
	// real has an export write the values received rather than those shown, in
	// anonymous mode. It goes back to those shown each time the menu opens.
	real bool
}

// menuAct is an entry of a menu and what it does.
type menuAct struct {
	item kit.MenuItem
	do   func(gtx C)
}

func (m *logMenus) open(u *ui, kind menuKind) {
	m.kind, m.real = kind, false
	m.menu.Open(u.th)
}

func (m *logMenus) openHeader(u *ui, col int) {
	m.col = col
	m.open(u, menuHeader)
}

func (m *logMenus) openRow(u *ui, msg *models.SyslogMessage, col int) {
	m.msg, m.col = msg, col
	m.open(u, menuRow)
}

func (m *logMenus) acts(p *logsPage) []menuAct {
	switch m.kind {
	case menuSeverity:
		return m.severities(p)
	case menuExport:
		return m.exports(p)
	case menuHeader:
		return m.columns(p)
	}
	return m.line(p)
}

func itemsOf(acts []menuAct) []kit.MenuItem {
	items := make([]kit.MenuItem, len(acts))
	for i, a := range acts {
		items[i] = a.item
	}
	return items
}

// update reads the open menu before the table does, whose arrows and Enter it
// takes.
func (m *logMenus) update(gtx C, p *logsPage) {
	if !m.menu.IsOpen() {
		return
	}
	acts := m.acts(p)
	m.menu.Update(gtx, itemsOf(acts))
	if i, ok := m.menu.Chosen(); ok && i < len(acts) && acts[i].do != nil {
		acts[i].do(gtx)
	}
}

func (m *logMenus) layout(gtx C, p *logsPage) {
	if m.menu.IsOpen() {
		p.u.th.Menu(&m.menu, itemsOf(m.acts(p))).Layout(gtx)
	}
}

func ticked(on bool) string {
	if on {
		return "check"
	}
	return ""
}

func (m *logMenus) severities(p *logsPage) []menuAct {
	var acts []menuAct
	for s := range 8 {
		on := slices.Contains(p.filter.Severities, s)
		acts = append(acts, menuAct{
			kit.MenuItem{Label: models.SeverityToLabel(models.Severity(s)), Icon: ticked(on), Keep: true, Dot: severityColours[s]},
			func(C) {
				f := p.filter
				f.Severities = slices.DeleteFunc(slices.Clone(f.Severities), func(o int) bool { return o == s })
				if !on {
					f.Severities = append(f.Severities, s)
					slices.Sort(f.Severities)
				}
				p.setFilter(f)
			},
		})
	}
	return acts
}

func (m *logMenus) exports(p *logsPage) []menuAct {
	u := p.u
	var acts []menuAct
	if u.anonymous {
		// The export follows the screen, and says so; the values received are
		// asked for by name, never by accident.
		said, other := "filter.exportingDisplayed", "filter.useRealValues"
		if m.real {
			said, other = "filter.exportingReal", "filter.useDisplayedValues"
		}
		acts = append(acts,
			menuAct{item: kit.MenuItem{Label: u.tr.T(other), Why: u.tr.T(said), Keep: true, Icon: "ghost"}, do: func(C) { m.real = !m.real }},
			menuAct{item: kit.MenuItem{Line: true}})
	}
	for _, f := range exportFormats {
		acts = append(acts, menuAct{
			kit.MenuItem{Label: u.tr.T("filter.exportAs", "format", u.tr.T(f.title))},
			func(C) {
				if u.anonymous && !m.real {
					p.export(p.messages(), f.id)
					return
				}
				filter, zone := p.filter, u.zoneName
				u.exported(func() (string, error) { return u.app.ExportLogs(filter, f.id, zone) })
			},
		})
	}
	return acts
}

func (m *logMenus) columns(p *logsPage) []menuAct {
	u := p.u
	keep := func() { u.prefer("columns", p.cols.widthsText()) }
	var acts []menuAct
	if m.col != colMessage {
		acts = append(acts, menuAct{kit.MenuItem{Label: u.tr.T("log.fitColumn")}, func(gtx C) { p.fit(gtx, m.col); keep() }})
	}
	acts = append(acts,
		menuAct{kit.MenuItem{Label: u.tr.T("log.fitAll")}, func(gtx C) {
			for i := range logColumns {
				p.fit(gtx, i)
			}
			keep()
		}},
		menuAct{kit.MenuItem{Label: u.tr.T("log.resetWidths")}, func(C) {
			p.cols = columnsAtFirst()
			keep()
			u.prefer("columns-hidden", p.cols.hiddenText())
			u.prefer("column-order", p.cols.orderText())
		}},
		menuAct{item: kit.MenuItem{Line: true}})
	for _, i := range p.cols.order {
		acts = append(acts, menuAct{
			kit.MenuItem{Label: u.tr.T(logColumns[i].title), Icon: ticked(!p.cols.hidden[i]), Keep: true},
			func(C) {
				p.cols.toggle(i)
				u.prefer("columns-hidden", p.cols.hiddenText())
			},
		})
	}
	return acts
}

// line is what there is to do with a message (LogRowMenu.svelte). What is
// copied is what is shown: a line on its way to a ticket must not carry what
// anonymous mode was turned on to hide, and the real value is one entry away,
// said out loud. A filter takes the real value, a stand-in matching nothing.
func (m *logMenus) line(p *logsPage) []menuAct {
	u, msg := p.u, m.msg
	copying := func(label, text string) menuAct {
		return menuAct{kit.MenuItem{Label: label}, func(gtx C) { u.copy(gtx, text) }}
	}
	acts := []menuAct{
		copying(u.tr.T("log.copyMessage"), p.masked(msg, msg.Message)),
		copying(u.tr.T("log.copyRaw"), p.masked(msg, msg.RawMessage)),
		copying(u.tr.T("log.copyJson"), messageJSON(p.displayed(msg))),
	}
	if m.col >= 0 {
		shown, real := p.cell(msg, m.col), p.value(msg, m.col)
		if strings.TrimSpace(shown) != "" {
			short := []rune(shown)
			if len(short) > 32 {
				short = append(short[:32:32], '…')
			}
			acts = append(acts, copying(u.tr.T("log.copyValue", "value", string(short)), shown))
			if shown != real {
				acts = append(acts, copying(u.tr.T("log.copyReal"), real))
			}
		}
	}
	line := menuAct{item: kit.MenuItem{Line: true}}
	if n := len(p.table.Selection()); n > 1 {
		acts = append(acts, line,
			menuAct{kit.MenuItem{Label: u.tr.T("log.copyPicked", "count", n)}, func(gtx C) { p.copyPicked(gtx, false) }},
			menuAct{kit.MenuItem{Label: u.tr.T("log.copyPickedJson", "count", n)}, func(gtx C) { p.copyPicked(gtx, true) }})
		for _, f := range exportFormats {
			if f.id == "html" {
				continue // A report is of a whole search.
			}
			label := u.tr.T("log.exportPickedAs", "count", n, "format", u.tr.T(f.title))
			if u.anonymous {
				label += " " + u.tr.T("filter.displayedSuffix")
			}
			acts = append(acts, menuAct{kit.MenuItem{Label: label}, func(C) { p.export(p.picked(), f.id) }})
		}
	}
	narrow := func(label string, change func(*models.FilterCriteria)) menuAct {
		return menuAct{kit.MenuItem{Label: label}, func(C) {
			f := p.filter
			change(&f)
			p.bar.put(p, f)
		}}
	}
	acts = append(acts, line)
	if msg.Hostname != "" {
		acts = append(acts, narrow(u.tr.T("log.filterHost"), func(f *models.FilterCriteria) { f.Hostname = msg.Hostname }))
	}
	if msg.AppName != "" {
		acts = append(acts, narrow(u.tr.T("log.filterApp"), func(f *models.FilterCriteria) { f.AppName = msg.AppName }))
	}
	acts = append(acts,
		narrow(u.tr.T("log.filterSeverity"), func(f *models.FilterCriteria) { f.Severities = []int{int(msg.Severity)} }),
		narrow(u.tr.T("log.around", "minutes", int(aroundLine/time.Minute)), func(f *models.FilterCriteria) {
			// Whole minutes, as the boxes show them.
			f.DateFrom = instant(msg.Timestamp.Add(-aroundLine).Truncate(time.Minute))
			f.DateTo = instant(msg.Timestamp.Add(aroundLine + time.Minute).Truncate(time.Minute))
		}))
	acts = append(acts, line)
	if msg.Protocol != "file" { // An imported line came from no device.
		acts = append(acts, menuAct{kit.MenuItem{Label: u.tr.T("log.readDevice")}, func(C) { u.readDevice(msg) }})
	}
	if u.assist.found {
		acts = append(acts, menuAct{kit.MenuItem{Label: u.tr.T("native.assistant.ask"), Icon: "message-square"}, func(C) {
			if msgs := p.picked(); len(msgs) > 1 {
				u.askAbout(msgs)
				return
			}
			u.askAbout([]*models.SyslogMessage{msg})
		}})
	}
	return append(acts,
		menuAct{kit.MenuItem{Label: u.tr.T("log.createAlert")}, func(C) {
			u.open(pageAlerts)
			u.alerts.write(ruleOf(msg))
		}})
}

// displayed is a message as it is shown: itself, or in anonymous mode a copy
// that names nobody.
func (p *logsPage) displayed(m *models.SyslogMessage) models.SyslogMessage {
	out := *m
	if p.u.anonymous {
		out.Hostname, out.SourceIP = p.u.masks.Host(m.Hostname), p.u.masks.IP(m.SourceIP)
		text := func(s string) string { return p.u.masks.TextFrom(m.Hostname, s) }
		out.Message, out.RawMessage, out.StructuredData = text(m.Message), text(m.RawMessage), text(m.StructuredData)
	}
	return out
}

// messageJSON is a message as lib/cells.ts's messageAsJSON writes it.
func messageJSON(m models.SyslogMessage) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(struct {
		Timestamp      time.Time       `json:"timestamp"`
		ReceivedAt     time.Time       `json:"receivedAt"`
		Severity       models.Severity `json:"severity"`
		SeverityLabel  string          `json:"severityLabel"`
		Facility       models.Facility `json:"facility"`
		FacilityLabel  string          `json:"facilityLabel"`
		Hostname       string          `json:"hostname"`
		AppName        string          `json:"appName"`
		ProcID         string          `json:"procID"`
		MsgID          string          `json:"msgID"`
		SourceIP       string          `json:"sourceIP"`
		Protocol       string          `json:"protocol"`
		StructuredData string          `json:"structuredData"`
		Message        string          `json:"message"`
	}{m.Timestamp, m.ReceivedAt, m.Severity, m.SeverityLabel, m.Facility, m.FacilityLabel, m.Hostname, m.AppName,
		m.ProcID, m.MsgID, m.SourceIP, m.Protocol, m.StructuredData, m.Message}); err != nil {
		return "" // A year past 9999, which JSON has no form for.
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func (p *logsPage) copyPicked(gtx C, asJSON bool) {
	var parts []string
	for _, m := range p.picked() {
		if asJSON {
			parts = append(parts, messageJSON(p.displayed(m)))
		} else {
			parts = append(parts, p.masked(m, m.Message))
		}
	}
	if len(parts) == 0 {
		return
	}
	if asJSON {
		p.u.copy(gtx, "[\n"+strings.Join(parts, ",\n")+"\n]")
		return
	}
	p.u.copy(gtx, strings.Join(parts, "\n"))
}

// export writes messages as they are shown, in the order they are.
func (p *logsPage) export(msgs []*models.SyslogMessage, format string) {
	out := make([]models.SyslogMessage, len(msgs))
	for i, m := range msgs {
		out[i] = p.displayed(m)
	}
	zone := p.u.zoneName
	p.u.exported(func() (string, error) { return p.u.app.ExportMessages(out, format, zone) })
}

// exported runs an export, which asks where to write, and says how it went; a
// dialog dismissed says nothing.
func (u *ui) exported(write func() (string, error)) {
	go func() {
		path, err := write()
		switch {
		case err != nil:
			u.tell(err.Error(), kit.StateBad)
		case path != "":
			u.tell(u.tr.T("filter.exportedTo", "path", path), kit.StateGood)
		}
	}()
}

func (u *ui) copy(gtx C, text string) {
	gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(text))})
	u.say(u.tr.T("log.copied"), kit.StateGood)
}
