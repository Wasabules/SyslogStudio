package native

import (
	"image"
	"image/color"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/search"
)

// severityColours are SEVERITY_COLORS, the same in both themes, and
// onSeverity what is written over them.
var (
	severityColours = [8]color.NRGBA{
		kit.RGB(0xff0040), kit.RGB(0xff4444), kit.RGB(0xff6644), kit.RGB(0xff8800),
		kit.RGB(0xffcc00), kit.RGB(0x44aaff), kit.RGB(0x66dd66), kit.RGB(0x888888),
	}
	onSeverity = kit.RGB(0x10161d)
)

func severityColour(s models.Severity) color.NRGBA {
	if s >= 0 && int(s) < len(severityColours) {
		return severityColours[s]
	}
	return severityColours[7]
}

// groupFields are what the list is grouped by, in the select's order.
var groupFields = []struct{ field, title string }{
	{"", "log.groupNone"},
	{search.GroupSeverity, "log.groupSeverity"},
	{search.GroupHostname, "log.groupHostname"},
	{search.GroupAppName, "log.groupApp"},
	{search.GroupSourceIP, "log.groupSource"},
}

// liveEvery is the least time between two readings of the live view: under a
// sustained flow the eye follows no faster, and the machine has other work.
const liveEvery = 150 * time.Millisecond

// logRow is a line of the list: a message, or the heading of a group.
type logRow struct {
	msg   *models.SyslogMessage
	group *logGroup
}

type logGroup struct {
	key   string
	count int
	msgs  []*models.SyslogMessage
}

// groupRow keys a heading, apart from the messages' ids.
type groupRow string

// logsPage is LogViewer.svelte with its filter bar and its detail: the
// messages as they are received, or the history's.
type logsPage struct {
	u     *ui
	table kit.Table
	cols  columnChoice
	bar   filterBar
	menus logMenus
	side  logDetail

	filter models.FilterCriteria

	mode     kit.Choice // 0 live, 1 history
	groupBy  kit.Select
	expand   widget.Clickable
	collapse widget.Clickable
	freeze   widget.Clickable
	resume   widget.Clickable
	follow   widget.Clickable
	prev     widget.Clickable
	next     widget.Clickable

	live    liveBuffer
	view    *liveView // nil while a goroutine has it
	stale   bool      // what is shown is no longer what there is to show
	readAt  time.Time
	result  liveResult
	frozen  bool
	held    liveBuffer // what is read while frozen
	heldEnd uint64

	hist history

	open    map[string]bool // the groups opened, by key
	groups  []*logGroup
	rows    []logRow
	version int
	count   int // the messages shown, those of closed groups too

	// shown caches what anonymous mode makes of the texts on screen: each
	// costs a tenth of a millisecond, every frame.
	shown map[[2]string]string
}

// history is a page of the database.
type history struct {
	page, total, pageSize int
	msgs                  []*models.SyslogMessage
	groups                []*logGroup
	loading               bool
	since                 time.Time
	ticket                int // the last question asked: an older one's answer is passed over
	scanned, toScan       int
	matched               int
}

func (p *logsPage) init(u *ui, prefs map[string]string) {
	p.u = u
	p.cols = readColumns(prefs)
	p.table.Follow(true)
	p.view = new(liveView)
	p.open = map[string]bool{}
	p.shown = map[[2]string]string{}
	p.side.init(prefs)
	p.bar.init(prefs)
	p.stale = true
}

func (p *logsPage) historyShown() bool { return p.mode.Selected == 1 }
func (p *logsPage) group() string      { return groupFields[p.groupBy.Selected].field }

func (p *logsPage) sortField() (string, bool) {
	if s := p.table.Sort; s.On {
		return logColumns[s.Col].sort, s.Desc
	}
	return "", true
}

// receive takes a batch of messages.
func (p *logsPage) receive(batch []models.SyslogMessage) {
	p.live.add(batch)
	if !p.frozen {
		p.stale = true
	}
}

// restart is the application driving another engine, or the window opening:
// what is shown is that engine's.
func (p *logsPage) restart(held []models.SyslogMessage, fresh bool) {
	if fresh {
		p.live = liveBuffer{}
	}
	p.live.start(held)
	p.setFrozen(false)
	p.stale = true
	if p.historyShown() {
		p.query(1)
	}
}

// clear empties the live view, and the application's buffer with it.
func (p *logsPage) clear() {
	go p.u.app.ClearMessages()
	p.live = liveBuffer{first: p.live.end()}
	p.setFrozen(false)
	p.side.msg, p.stale = nil, true
}

func (p *logsPage) setFrozen(on bool) {
	p.frozen = on
	p.held = liveBuffer{}
	if on {
		p.held, p.heldEnd = p.live, p.live.end()
	}
	p.stale = true
}

// changed is the filter, the sort or the grouping having changed.
func (p *logsPage) changed() {
	if p.historyShown() {
		p.query(1)
		return
	}
	p.stale = true
}

func (p *logsPage) setFilter(f models.FilterCriteria) {
	if sameFilter(f, p.filter) {
		return
	}
	p.filter = f
	p.changed()
}

// readLive has a goroutine read the live view again when it is due, one at a
// time.
func (p *logsPage) readLive(gtx C) {
	if !p.stale || p.view == nil || p.historyShown() {
		return
	}
	if due := p.readAt.Add(liveEvery); gtx.Now.Before(due) {
		gtx.Execute(op.InvalidateCmd{At: due})
		return
	}
	from := p.live
	if p.frozen {
		from = p.held
	}
	sort, desc := p.sortField()
	q := liveQuery{filter: p.filter, sort: sort, desc: desc, group: p.group()}
	view := p.view
	p.view, p.stale, p.readAt = nil, false, gtx.Now
	go func() {
		result := view.build(from.msgs, from.first, q)
		p.u.box.post(func() {
			p.view, p.result = view, result
			if !p.historyShown() {
				p.showLive()
			}
		})
	}()
}

// showLive makes the rows of what the live view was read as.
func (p *logsPage) showLive() {
	p.groups = nil
	for _, g := range p.result.groups {
		p.groups = append(p.groups, &logGroup{key: g.Key, count: len(g.Messages), msgs: g.Messages})
	}
	p.show(p.result.msgs, p.groups)
}

func (p *logsPage) showHistory() {
	p.groups = p.hist.groups
	p.show(p.hist.msgs, p.groups)
}

// show makes the rows: the messages, or when grouped the groups with the
// messages of those opened under them.
func (p *logsPage) show(msgs []*models.SyslogMessage, groups []*logGroup) {
	p.version++
	p.count = len(msgs)
	if p.group() == "" {
		p.rows = make([]logRow, len(msgs))
		for i, m := range msgs {
			p.rows[i].msg = m
		}
		return
	}
	p.rows, p.count = nil, 0
	for _, g := range groups {
		p.count += g.count
		p.rows = append(p.rows, logRow{group: g})
		if p.open[g.key] {
			for _, m := range g.msgs {
				p.rows = append(p.rows, logRow{msg: m})
			}
		}
	}
}

func (p *logsPage) reshow() {
	if p.historyShown() {
		p.showHistory()
	} else {
		p.showLive()
	}
}

// query asks the database for a page, or for the groups, and shows them.
func (p *logsPage) query(page int) {
	h := &p.hist
	h.ticket++
	ticket := h.ticket
	h.loading, h.since, h.scanned, h.toScan, h.matched = true, time.Now(), 0, 0, 0
	sort, desc := p.sortField()
	dir := "asc"
	if desc {
		dir = "desc"
	}
	q := models.QueryOptions{Filter: p.filter, Page: page, PageSize: messagesPerPage, SortField: sort, SortDir: dir}
	field := p.group()
	app, post := p.u.app, p.u.box.post
	if field == "" {
		go func() {
			r := app.QueryMessages(q)
			post(func() {
				if h.ticket != ticket {
					return
				}
				h.loading, h.page, h.total, h.pageSize = false, r.Page, r.Total, r.PageSize
				h.msgs, h.groups = pointers(r.Messages), nil
				p.table.ToTop()
				p.showHistory()
			})
		}()
		return
	}
	go func() {
		sums := app.QueryMessageGroups(q.Filter, field)
		post(func() {
			if h.ticket != ticket {
				return
			}
			h.loading, h.msgs, h.groups = false, nil, make([]*logGroup, len(sums))
			for i, s := range sums {
				h.groups[i] = &logGroup{key: s.Key, count: s.Count}
			}
			p.table.ToTop()
			p.showHistory()
			p.fillGroups()
		})
	}()
}

// openedAtOnce is how many of the history's groups are read when all are
// opened: each is a query, and up to groupPage messages.
const openedAtOnce = 100

// fillGroups reads the messages of the history's groups that are open and
// were not read, one after the other, until something else is asked.
func (p *logsPage) fillGroups() {
	h := &p.hist
	var missing []*logGroup
	for _, g := range h.groups {
		if p.open[g.key] && g.msgs == nil && len(missing) < openedAtOnce {
			missing = append(missing, g)
		}
	}
	if len(missing) == 0 {
		return
	}
	h.ticket++
	ticket := h.ticket
	sort, desc := p.sortField()
	dir := "asc"
	if desc {
		dir = "desc"
	}
	filter, field := p.filter, p.group()
	app, post := p.u.app, p.u.box.post
	go func() {
		for _, g := range missing {
			f := filter
			f.GroupField, f.GroupKey = field, g.key
			r := app.QueryMessages(models.QueryOptions{Filter: f, Page: 1, PageSize: groupPage, SortField: sort, SortDir: dir})
			still := make(chan bool, 1)
			post(func() {
				if h.ticket == ticket {
					g.msgs = append([]*models.SyslogMessage{}, pointers(r.Messages)...)
					p.showHistory()
				}
				still <- h.ticket == ticket
			})
			select {
			case ok := <-still:
				if !ok {
					return
				}
			case <-time.After(10 * time.Second):
				return // The window is no longer drawn.
			}
		}
	}()
}

func pointers(msgs []models.SyslogMessage) []*models.SyslogMessage {
	out := make([]*models.SyslogMessage, len(msgs))
	for i := range msgs {
		out[i] = &msgs[i]
	}
	return out
}

// progress is the database saying how far a search that reads every message
// has got.
func (p *logsPage) progress(data map[string]any) {
	number := func(key string) int {
		switch n := data[key].(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		}
		return 0
	}
	p.hist.scanned, p.hist.toScan, p.hist.matched = number("scanned"), number("total"), number("matched")
}

// messages are the messages on screen, in the order they are shown.
func (p *logsPage) messages() []*models.SyslogMessage {
	out := make([]*models.SyslogMessage, 0, len(p.rows))
	for _, r := range p.rows {
		if r.msg != nil {
			out = append(out, r.msg)
		}
	}
	return out
}

func (p *logsPage) picked() []*models.SyslogMessage {
	var out []*models.SyslogMessage
	for _, i := range p.table.Selection() {
		if m := p.rows[i].msg; m != nil {
			out = append(out, m)
		}
	}
	return out
}

// goTo opens a message in the detail and shows its row.
func (p *logsPage) goTo(i int) {
	p.side.msg = p.rows[i].msg
	p.table.Select(p.rows[i].msg.ID)
	p.table.Show(i)
}

func (p *logsPage) update(gtx C) {
	if p.mode.Update(gtx) {
		p.hist.ticket++
		p.hist.loading = false
		p.rows, p.version = nil, p.version+1
		p.table.Forget()
		if p.historyShown() {
			p.table.Follow(false)
			p.query(1)
		} else {
			p.table.Follow(true)
			p.table.ToEnd()
			p.stale = true
			p.showLive()
		}
	}
	if p.groupBy.Update(gtx, len(groupFields)) {
		p.open = map[string]bool{}
		p.rows, p.version = nil, p.version+1
		p.table.Forget()
		p.table.Follow(!p.historyShown() && p.group() == "")
		p.changed()
	}
	if p.expand.Clicked(gtx) {
		for _, g := range p.groups {
			p.open[g.key] = true
		}
		p.reshow()
		if p.historyShown() {
			p.fillGroups()
		}
	}
	if p.collapse.Clicked(gtx) {
		p.open = map[string]bool{}
		p.reshow()
	}
	if p.freeze.Clicked(gtx) || p.resume.Clicked(gtx) {
		p.setFrozen(!p.frozen)
	}
	if p.follow.Clicked(gtx) {
		p.table.ToEnd()
	}
	if p.prev.Clicked(gtx) && p.hist.page > 1 {
		p.query(p.hist.page - 1)
	}
	if p.next.Clicked(gtx) && p.hist.page < p.pages() {
		p.query(p.hist.page + 1)
	}
	p.menus.update(gtx, p)
	p.bar.update(gtx, p)
	p.side.update(gtx, p)
	for _, e := range p.table.Update(gtx) {
		p.tableEvent(gtx, e)
	}
	p.keys(gtx)
	p.readLive(gtx)
}

func (p *logsPage) tableEvent(gtx C, e kit.TableEvent) {
	u := p.u
	switch e.Kind {
	case kit.TableClick:
		// Pressed again, an open message is closed.
		if m := p.rows[e.Row].msg; p.side.msg != nil && p.side.msg.ID == m.ID && len(p.table.Selection()) == 1 {
			p.side.msg = nil
		} else {
			p.side.msg = m
		}
	case kit.TableMenu:
		p.menus.openRow(u, p.rows[e.Row].msg, e.Col)
	case kit.TableHeading:
		g := p.rows[e.Row].group
		p.open[g.key] = !p.open[g.key]
		p.reshow()
		if p.historyShown() {
			p.fillGroups()
		}
	case kit.TableSorted:
		p.changed()
	case kit.TableMoved:
		p.cols.order = p.table.Order()
		u.prefer("column-order", p.cols.orderText())
	case kit.TableResize:
		p.cols.width[e.Col] = clampColumn(e.Width)
	case kit.TableResized:
		p.cols.width[e.Col] = clampColumn(e.Width)
		u.prefer("columns", p.cols.widthsText())
	case kit.TableFit:
		p.fit(gtx, e.Col)
		u.prefer("columns", p.cols.widthsText())
	case kit.TableHeaderMenu:
		p.menus.openHeader(u, e.Col)
	case kit.TableKey:
		if e.Name == "C" {
			p.copyPicked(gtx, false)
		} else if (e.Name == key.NameReturn || e.Name == key.NameEnter) && e.Row >= 0 {
			p.side.msg = p.rows[e.Row].msg
		}
	}
}

// keys reads what works wherever the focus is in the page, and follows the
// row the arrows moved to when the detail is open.
func (p *logsPage) keys(gtx C) {
	if p.bar.picking() {
		return
	}
	if p.menus.menu.IsOpen() || p.bar.naming || p.u.onTop() != nil {
		return // Theirs until they are closed.
	}
	for {
		ev, ok := gtx.Event(
			key.Filter{Name: key.NameEscape},
			key.Filter{Required: key.ModShortcut, Name: "F"},
			key.Filter{Focus: &p.table, Name: "/"},
		)
		if !ok {
			break
		}
		e, ok := ev.(key.Event)
		if !ok || e.State != key.Press {
			continue
		}
		switch {
		case e.Name != key.NameEscape:
			p.bar.focusSearch(gtx)
		case p.bar.typing(gtx):
			p.table.Focus(gtx) // Leaving a field is what Escape does there.
		case p.side.msg != nil:
			p.side.msg = nil
		default:
			p.table.Select()
		}
	}
	if id := p.table.CursorKey(); p.side.msg != nil && id != nil && id != any(p.side.msg.ID) && gtx.Focused(&p.table) && p.table.Selected(id) {
		if at := p.table.Cursor(); at >= 0 {
			p.side.msg = p.rows[at].msg
		}
	}
}

func (p *logsPage) pages() int {
	if p.hist.pageSize <= 0 {
		return 1
	}
	return max(1, (p.hist.total+p.hist.pageSize-1)/p.hist.pageSize)
}

// value is a cell's text as it was received.
func (p *logsPage) value(m *models.SyslogMessage, col int) string {
	switch col {
	case colSeverity:
		return m.SeverityLabel
	case colTimestamp:
		return p.u.at(m.Timestamp)
	case colReceived:
		return p.u.at(m.ReceivedAt)
	case colProtocol:
		return m.Protocol
	case colSource:
		return m.SourceIP
	case colHostname:
		return m.Hostname
	case colApp:
		return m.AppName
	case colProcID:
		return m.ProcID
	case colFacility:
		return m.FacilityLabel
	case colMsgID:
		return m.MsgID
	case colVersion:
		if m.Version != 0 {
			return strconv.Itoa(m.Version)
		}
		return ""
	}
	return m.Message
}

// cell is a cell's text as it is shown: in anonymous mode, a stand-in's.
func (p *logsPage) cell(m *models.SyslogMessage, col int) string {
	v := p.value(m, col)
	if !p.u.anonymous {
		return v
	}
	switch col {
	case colSource:
		return p.u.masks.IP(v)
	case colHostname:
		return p.u.masks.Host(v)
	case colMessage:
		return p.masked(m, v)
	}
	return v
}

// masked is a text of a message in anonymous mode's stand-ins.
func (p *logsPage) masked(m *models.SyslogMessage, s string) string {
	if !p.u.anonymous {
		return s
	}
	k := [2]string{m.Hostname, s}
	out, ok := p.shown[k]
	if !ok {
		if len(p.shown) > 2000 {
			clear(p.shown)
		}
		out = p.u.masks.TextFrom(m.Hostname, s)
		p.shown[k] = out
	}
	return out
}

// fit makes a column as wide as the widest it holds, its title included.
// Measuring is laying out, so only the longest texts are measured: letters are
// not all as wide, but no short text is wider than the longest fifty.
func (p *logsPage) fit(gtx C, col int) {
	if col == colMessage {
		return
	}
	const sample, measured = 5000, 50
	seen := map[string]bool{}
	var texts []string
	for i, m := range p.messages() {
		if i == sample {
			break
		}
		if t := p.cell(m, col); !seen[t] {
			seen[t] = true
			texts = append(texts, t)
		}
	}
	slices.SortFunc(texts, func(a, b string) int { return utf8.RuneCountInString(b) - utf8.RuneCountInString(a) })
	gtx.Constraints = layout.Constraints{Max: image.Pt(1<<16, 1<<10)}
	width := func(l kit.LabelStyle) int {
		m := op.Record(gtx.Ops)
		defer m.Stop()
		return l.Layout(gtx).Size.X
	}
	widest := width(p.u.th.Label(11, p.u.th.C.Text, p.title(col)).Bold()) + gtx.Dp(16) // and the sort's arrow
	for _, t := range texts[:min(measured, len(texts))] {
		l := p.u.th.Label(12, p.u.th.C.Text, t)
		if logColumns[col].mono {
			l = p.u.th.Code(11, p.u.th.C.Text, t)
		}
		w := width(l)
		if col == colSeverity {
			w += gtx.Dp(12) // the badge's own room
		}
		widest = max(widest, w)
	}
	p.cols.width[col] = clampColumn(gtx.Metric.PxToDp(widest) + 2*cellPad + 1)
}

const cellPad = 5 // dp

func (p *logsPage) title(col int) string {
	t := p.u.tr.T(logColumns[col].title)
	if col == colTimestamp {
		t += "  " + time.Now().In(p.u.zone).Format("MST")
	}
	return t
}

func (p *logsPage) model() kit.TableModel {
	titles := make([]string, len(logColumns))
	for i := range titles {
		titles[i] = p.title(i)
	}
	return kit.TableModel{
		Columns: p.cols.table(func(i int) string { return titles[i] }),
		Rows:    len(p.rows), Version: p.version, Ordered: true, Pad: cellPad,
		Key: func(i int) any {
			if g := p.rows[i].group; g != nil {
				return groupRow(g.key)
			}
			return p.rows[i].msg.ID
		},
		Text:        func(i, col int) string { return p.cell(p.rows[i].msg, col) },
		Cell:        p.drawCell,
		Heading:     func(i int) bool { return p.rows[i].group != nil },
		DrawHeading: func(gtx C, i int) D { return p.drawHeading(gtx, p.rows[i].group) },
	}
}

func (p *logsPage) drawCell(gtx C, row, col int) D {
	m, c, th := p.rows[row].msg, p.u.th.C, p.u.th
	s := p.cell(m, col)
	switch col {
	case colSeverity:
		return p.severity(gtx, m)
	case colMessage:
		return th.Label(12, c.Text, oneLine(s)).Layout(gtx)
	case colHostname:
		return th.Label(12, c.Text, s).Layout(gtx)
	case colApp:
		return th.Label(12, c.Accent, s).Layout(gtx)
	case colTimestamp, colSource, colProcID:
		return th.Code(11, c.TextLight, s).Layout(gtx)
	case colReceived, colVersion:
		return th.Code(11, c.Muted, s).Layout(gtx)
	case colProtocol:
		return th.Label(11, c.Muted, s).Layout(gtx)
	}
	return th.Label(11, c.TextLight, s).Layout(gtx)
}

// oneLine is a message on one line, however many it has.
func oneLine(s string) string {
	if strings.ContainsAny(s, "\r\n") {
		return strings.Join(strings.Fields(s), " ")
	}
	return s
}

// severity is .severity-badge.
func (p *logsPage) severity(gtx C, msg *models.SyslogMessage) D {
	gtx.Constraints.Min = image.Point{}
	m := op.Record(gtx.Ops)
	dims := layout.Inset{Left: 6, Right: 6, Top: 1, Bottom: 1}.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Min.X = min(gtx.Dp(48), gtx.Constraints.Max.X)
		return layout.Center.Layout(gtx, p.u.th.Label(10, onSeverity, msg.SeverityLabel).Bold().Layout)
	})
	call := m.Stop()
	kit.Fill(gtx, severityColour(msg.Severity), image.Rectangle{Max: dims.Size}, gtx.Dp(3))
	call.Add(gtx.Ops)
	return dims
}

func (p *logsPage) groupColour(key string) color.NRGBA {
	if p.group() == search.GroupSeverity {
		for s := range models.Severity(8) {
			if models.SeverityToLabel(s) == key {
				return severityColour(s)
			}
		}
		return p.u.th.C.Accent
	}
	// A colour of its own, the same from one day to the next.
	var hash int32
	for _, r := range key {
		hash = hash*31 + r
	}
	return hsl(float64(uint32(hash)%360), 0.55, 0.55)
}

// hsl is a colour as CSS writes it.
func hsl(h, s, l float64) color.NRGBA {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	rgb := [6][3]float64{{c, x, 0}, {x, c, 0}, {0, c, x}, {0, x, c}, {x, 0, c}, {c, 0, x}}[int(h/60)%6]
	b := func(v float64) uint8 { return uint8(math.Round((v + m) * 255)) }
	return color.NRGBA{R: b(rgb[0]), G: b(rgb[1]), B: b(rgb[2]), A: 255}
}

// groupName is a group's key as it is shown.
func (p *logsPage) groupName(key string) string {
	switch {
	case key == "":
		return p.u.tr.T("native.noValue")
	case !p.u.anonymous:
		return key
	case p.group() == search.GroupHostname:
		return p.u.masks.Host(key)
	case p.group() == search.GroupSourceIP:
		return p.u.masks.IP(key)
	}
	return key
}

func (p *logsPage) drawHeading(gtx C, g *logGroup) D {
	c, col := p.u.th.C, p.groupColour(g.key)
	size := image.Pt(gtx.Constraints.Max.X, gtx.Dp(30))
	if most := p.groups[0].count; most > 0 {
		paint.FillShape(gtx.Ops, kit.Wash(col, 0.15), clip.Rect{Max: image.Pt(size.X*g.count/most, size.Y)}.Op())
	}
	chevron := "chevron-right"
	if p.open[g.key] {
		chevron = "chevron-down"
	}
	gtx.Constraints = layout.Exact(size)
	return layout.W.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Min.Y = 0
		return layout.Inset{Left: 10, Right: 10}.Layout(gtx, func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return icon.Layout(gtx, chevron, 12, c.Muted) }),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Rigid(func(gtx C) D { return lamp(gtx, col, 8) }),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Rigid(p.u.th.Label(12, c.Text, p.groupName(g.key)).Bold().Layout),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Rigid(p.u.th.Label(11, c.Muted, "("+p.u.number(g.count)+")").Layout),
			)
		})
	})
}

func (p *logsPage) layout(gtx C) D {
	p.update(gtx)
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(p.bar.layoutFor(p)),
		layout.Rigid(p.frozenBar),
		layout.Rigid(func(gtx C) D { return p.u.backupBanner.layout(gtx, p.u) }),
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{}.Layout(gtx,
				layout.Flexed(1, p.list),
				layout.Rigid(func(gtx C) D { return p.side.layout(gtx, p) }),
			)
		}),
		layout.Rigid(p.footer),
	)
}

// list is the table, or over it why it shows nothing.
func (p *logsPage) list(gtx C) D {
	p.table.SetOrder(p.cols.order)
	dims := p.u.th.Table(&p.table, p.model()).Layout(gtx)
	gtx.Constraints = layout.Exact(dims.Size)
	c := p.u.th.C
	switch h := &p.hist; {
	case p.historyShown() && h.loading:
		// A page that comes at once is not worth a flash.
		if wait := h.since.Add(200 * time.Millisecond); gtx.Now.Before(wait) {
			gtx.Execute(op.InvalidateCmd{At: wait})
			return dims
		}
		paint.FillShape(gtx.Ops, kit.Wash(c.Bg, 0.85), clip.Rect{Max: dims.Size}.Op())
		text := p.u.tr.T("log.loadingHistory")
		if h.toScan > 0 {
			text = strconv.Itoa(100*h.scanned/h.toScan) + " % — " +
				p.u.number(h.matched) + " " + p.u.tr.T("log.matchesFound")
		}
		layout.Center.Layout(gtx, p.u.th.Label(13, c.Accent, text).Bold().Layout)
	case len(p.rows) == 0:
		text := "log.emptyState"
		if p.historyShown() {
			text = "log.noHistoryResults"
		}
		layout.Center.Layout(gtx, func(gtx C) D {
			gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(420))
			return p.u.th.Label(14, c.Muted, p.u.tr.T(text)).Wrapped(4).Layout(gtx)
		})
	}
	return dims
}

// frozenBar says the list is held, and how many messages wait.
func (p *logsPage) frozenBar(gtx C) D {
	if !p.frozen || p.historyShown() {
		return D{}
	}
	c, th := p.u.th.C, p.u.th
	text := p.u.tr.T("log.frozen")
	if n := p.live.end() - p.heldEnd; n > 0 {
		text += "  ·  " + p.u.tr.T("log.frozenCount", "count", int(n))
	}
	return band(gtx, kit.Wash(c.Accent, 0.15), layout.Inset{Left: 12, Right: 12, Top: 4, Bottom: 4}, func(gtx C) D {
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D { return lamp(gtx, c.Accent, 7) }),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Flexed(1, th.Label(11, c.Text, text).Layout),
			layout.Rigid(th.Button(&p.resume, kit.Tertiary, p.u.tr.T("log.resume")).Smaller().Layout),
		)
	})
}

// band is a bar across the page: w over a colour, as tall as w needs.
func band(gtx C, col color.NRGBA, in layout.Inset, w layout.Widget) D {
	gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
	m := op.Record(gtx.Ops)
	dims := in.Layout(gtx, w)
	call := m.Stop()
	dims.Size.X = gtx.Constraints.Max.X
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: dims.Size}.Op())
	call.Add(gtx.Ops)
	return dims
}

// footer is what the list shows and how: the received or the stored, how many,
// how they are grouped, and whether they move.
func (p *logsPage) footer(gtx C) D {
	u, th, c := p.u, p.u.th, p.u.th.C
	count := u.tr.T("log.messageCount", "count", p.count)
	if p.historyShown() {
		n := p.hist.total
		if p.group() != "" {
			n = p.count
		}
		count = u.tr.T("log.historyCount", "count", n)
	}
	titles := make([]string, len(groupFields))
	for i, g := range groupFields {
		titles[i] = u.tr.T(g.title)
	}
	grouped := p.group() != ""

	left := []layout.Widget{
		th.Segmented(&p.mode, u.tr.T("log.live"), u.tr.T("log.history")).Layout,
		th.Label(12, c.TextLight, count).Layout,
		th.Select(&p.groupBy, titles...).Wide(170).Layout,
	}
	if grouped && len(p.groups) > 0 {
		left = append(left,
			th.Button(&p.expand, kit.Tertiary, u.tr.T("log.expandAll")).Smaller().Layout,
			th.Button(&p.collapse, kit.Tertiary, u.tr.T("log.collapseAll")).Smaller().Layout)
	}
	if !p.historyShown() {
		word := "log.freeze"
		if p.frozen {
			word = "log.resume"
		}
		left = append(left, th.Button(&p.freeze, kit.Tertiary, u.tr.T(word)).Smaller().On(p.frozen).Layout)
		if !grouped && !p.table.AtEnd() {
			left = append(left, th.Button(&p.follow, kit.Tertiary, u.tr.T("log.autoScroll")).WithIcon("chevron-down").Smaller().Layout)
		}
	} else if !grouped && p.pages() > 1 {
		left = append(left, func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(th.IconButton(&p.prev, "chevron-left").Off(p.hist.page <= 1).Layout),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(th.Label(12, c.TextLight, u.number(p.hist.page)+" / "+u.number(p.pages())).Layout),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(th.IconButton(&p.next, "chevron-right").Off(p.hist.page >= p.pages()).Layout),
			)
		})
	}
	dims := band(gtx, c.Card, layout.Inset{Left: 12, Right: 12, Top: 6, Bottom: 6}, func(gtx C) D { return kit.Flow(gtx, 10, left...) })
	paint.FillShape(gtx.Ops, c.Border, clip.Rect{Max: image.Pt(dims.Size.X, gtx.Dp(1))}.Op())
	return dims
}

// overlay draws what is over the whole window: the menus and the dialog.
func (p *logsPage) overlay(gtx C) {
	p.menus.layout(gtx, p)
	p.bar.dialog(gtx, p)
}
