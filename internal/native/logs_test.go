package native

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/io/key"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/search"
)

var noon = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// message is message n of a test: one a second, from three hosts.
func message(n int) models.SyslogMessage {
	sev := models.Severity(n % 8)
	host := fmt.Sprintf("web-%02d", n%3)
	return models.SyslogMessage{
		ID: fmt.Sprint("m", n), Timestamp: noon.Add(time.Duration(n) * time.Second), ReceivedAt: noon.Add(time.Duration(n) * time.Second),
		Severity: sev, SeverityLabel: models.SeverityToLabel(sev), Facility: 4, FacilityLabel: "auth",
		Hostname: host, AppName: "sshd", ProcID: fmt.Sprint(100 + n), SourceIP: fmt.Sprintf("10.4.2.%d", n%3+1), Protocol: "UDP", Version: 1,
		Message:    fmt.Sprintf("Failed password for root from 10.9.9.9 attempt %d", n),
		RawMessage: fmt.Sprintf("<%d>1 - %s sshd - - - attempt %d", 32+int(sev), host, n),
	}
}

func messages(from, to int) []models.SyslogMessage {
	var out []models.SyslogMessage
	for n := from; n < to; n++ {
		out = append(out, message(n))
	}
	return out
}

func idsOf(msgs []*models.SyslogMessage) []string {
	var out []string
	for _, m := range msgs {
		out = append(out, m.ID)
	}
	return out
}

// Read again and again as messages come and go, the live view shows what it
// would read at once.
func TestTheLiveViewIsWhatReadingItWholeWouldShow(t *testing.T) {
	queries := []liveQuery{
		{},
		{filter: models.FilterCriteria{Hostname: "web-01"}},
		{filter: models.FilterCriteria{Hostname: "web-01"}, sort: "severity", desc: true},
		{filter: models.FilterCriteria{Search: "attempt 12"}, sort: "message"},
		{filter: models.FilterCriteria{Search: "attempt 12"}, group: search.GroupSeverity},
		{group: search.GroupHostname},
	}
	var b liveBuffer
	var v liveView
	for round := range 60 {
		b.add(messages(round*500, round*500+500))
		q := queries[round/3%len(queries)]
		got := v.build(b.msgs, b.first, q)
		var once liveView
		want := once.build(b.msgs, b.first, q)
		if !slices.Equal(idsOf(got.msgs), idsOf(want.msgs)) || len(got.groups) != len(want.groups) {
			t.Fatalf("round %d, %+v: %d messages, want %d", round, q, len(got.msgs), len(want.msgs))
		}
	}
	if len(b.msgs) != liveMax || b.end() != 30000 || b.msgs[0].ID != "m20000" {
		t.Errorf("the buffer holds %d messages from %s", len(b.msgs), b.msgs[0].ID)
	}
	// Emptied, and refilled from the start.
	if got := v.build(nil, 0, liveQuery{}); len(got.msgs) != 0 {
		t.Errorf("an empty buffer shows %d messages", len(got.msgs))
	}
}

// What came while the application was asked what it held is there once, after.
func TestTheMessagesHeldBeforeTheWindowComeFirstAndOnce(t *testing.T) {
	var b liveBuffer
	b.add(messages(3, 6))
	b.start(messages(0, 5))
	var ids []string
	for _, m := range b.msgs {
		ids = append(ids, m.ID)
	}
	if want := []string{"m0", "m1", "m2", "m3", "m4", "m5"}; !slices.Equal(ids, want) {
		t.Errorf("holds %v", ids)
	}
}

func openLogs(t *testing.T, a *fakeApp, prefs map[string]string, received []models.SyslogMessage) *window {
	t.Helper()
	if prefs == nil {
		prefs = map[string]string{}
	}
	if prefs["timezone"] == "" {
		prefs["timezone"] = `{"mode":"utc"}`
	}
	w := open(t, a, "en", prefs)
	w.u.onEvent("syslog:messages", received)
	w.rows(len(received))
	return w
}

// rows waits until the list has n lines.
func (w *window) rows(n int) {
	w.t.Helper()
	w.until(fmt.Sprintf("%d lines (%d)", n, len(w.u.logs.rows)), func() bool { return len(w.u.logs.rows) == n })
}

func (w *window) press(name key.Name, mods key.Modifiers) {
	w.r.Queue(key.Event{Name: name, Modifiers: mods, State: key.Press})
	w.frame()
	w.frame()
}

// clipboard is what was copied.
func (w *window) clipboard() string {
	w.t.Helper()
	_, data, ok := w.r.WriteClipboard()
	if !ok {
		w.t.Fatal("nothing was copied")
	}
	return string(data)
}

func TestReceivedMessagesAreShownFilteredAndSorted(t *testing.T) {
	w := openLogs(t, newFakeApp(), nil, messages(0, 30))
	if !w.shows("attempt 29") || !w.shows("2026-12-20 12:00:29") || !w.shows("30 messages") {
		t.Fatalf("shows %q", w.texts())
	}
	p := &w.u.logs
	p.bar.host.SetText("web-01")
	p.bar.typedAt = time.Now()
	w.rows(10)
	w.click("Clear Filters")
	w.rows(30)
	p.table.Sort = kit.TableSort{On: true, Col: colMessage}
	p.changed()
	w.until("sorted by message", func() bool { return p.rows[1].msg.ID == "m1" && p.rows[2].msg.ID == "m10" })

	// A search narrows a list that follows the newest without stopping it.
	p.table.Sort = kit.TableSort{}
	p.changed()
	p.table.ToEnd()
	w.until("following", func() bool { return p.rows[1].msg.ID == "m1" && p.rows[2].msg.ID == "m2" && p.table.AtEnd() })

	// More come, through the filter in force.
	p.bar.put(p, models.FilterCriteria{Search: "attempt 3"})
	w.rows(1)
	w.u.onEvent("syslog:messages", messages(30, 40))
	w.rows(11)
	p.bar.put(p, models.FilterCriteria{})
	w.rows(40)
	w.frame()
	if !p.table.AtEnd() || !w.shows("attempt 39") {
		t.Errorf("the list no longer follows: %q", w.texts())
	}
}

// BenchmarkFrame is a frame of the whole window over ten thousand messages,
// without what the graphics card does of it.
func BenchmarkFrame(b *testing.B) {
	for _, anonymous := range []string{"false", "true"} {
		b.Run("anonymous="+anonymous, func(b *testing.B) {
			a := newFakeApp()
			a.held = messages(0, liveMax)
			w := open(b, a, "en", map[string]string{"anonymous": anonymous})
			w.rows(liveMax)
			b.ReportAllocs()
			for b.Loop() {
				w.frame()
			}
		})
	}
}

// A search that does not compile keeps everything, and says why.
func TestASearchThatDoesNotCompileSaysWhy(t *testing.T) {
	w := openLogs(t, newFakeApp(), nil, messages(0, 5))
	p := &w.u.logs
	p.bar.put(p, models.FilterCriteria{Search: "(", SearchMode: search.ModeRegex})
	w.until("the error", func() bool { return w.shows("Not applied: invalid regular expression") })
	w.rows(5)
}

func TestHeldTheListKeepsStillAndCounts(t *testing.T) {
	w := openLogs(t, newFakeApp(), nil, messages(0, 5))
	w.click("Freeze")
	w.u.onEvent("syslog:messages", messages(5, 12))
	w.until("the count of those waiting", func() bool { return w.shows("7 new messages waiting") })
	time.Sleep(2 * liveEvery)
	w.frame()
	if n := len(w.u.logs.rows); n != 5 {
		t.Fatalf("held, the list went to %d lines", n)
	}
	// Held, it can still be searched.
	w.u.logs.bar.put(&w.u.logs, models.FilterCriteria{Hostname: "web-01"})
	w.rows(2)
	w.u.logs.bar.put(&w.u.logs, models.FilterCriteria{})
	w.rows(5)
	w.click("Resume")
	w.rows(12)
}

func TestTheHistoryIsPagedSortedAndGrouped(t *testing.T) {
	a := newFakeApp()
	a.stored = messages(0, 450)
	w := openLogs(t, a, nil, nil)
	w.click("History")
	w.rows(200)
	if !w.shows("450 stored messages") || !w.shows("1 / 3") {
		t.Fatalf("shows %q", w.texts())
	}
	p := &w.u.logs
	w.u.box.post(func() { p.query(3) })
	w.rows(50)
	// Another question goes back to the first page.
	p.table.Sort = kit.TableSort{On: true, Col: colHostname, Desc: true}
	p.changed()
	w.rows(200)
	last := a.queries[len(a.queries)-1]
	if last.Page != 1 || last.SortField != "hostname" || last.SortDir != "desc" {
		t.Errorf("asked %+v", last)
	}

	p.groupBy.Choose(1)
	w.rows(8)
	p.open["Error"] = true
	p.fillGroups()
	w.rows(8 + 56)
	last = a.queries[len(a.queries)-1]
	if last.Filter.GroupField != search.GroupSeverity || last.Filter.GroupKey != "Error" {
		t.Errorf("asked %+v", last)
	}
	w.click("Expand all groups")
	w.rows(8 + 450)
	w.click("Live")
	w.rows(0)
}

// An answer that comes after another question was asked is not shown.
func TestALateAnswerOfTheHistoryIsPassedOver(t *testing.T) {
	a := newFakeApp()
	a.stored = messages(0, 100)
	w := openLogs(t, a, nil, nil)
	p := &w.u.logs
	p.mode.Selected = 1
	a.mu.Lock() // The first question waits.
	p.query(1)
	p.filter = models.FilterCriteria{Hostname: "web-01"}
	p.query(1)
	a.mu.Unlock()
	w.rows(33)
	time.Sleep(50 * time.Millisecond)
	w.frame()
	if len(p.rows) != 33 {
		t.Errorf("a late answer made it %d lines", len(p.rows))
	}
}

func TestAMessageIsOpenedWalkedAndClosed(t *testing.T) {
	w := openLogs(t, newFakeApp(), nil, messages(0, 10))
	p := &w.u.logs
	w.click("web-01") // The host of message 1, the first of three.
	if p.side.msg == nil || p.side.msg.ID != "m1" {
		t.Fatalf("opened %+v", p.side.msg)
	}
	w.until("the MAC", func() bool { return w.shows("00:11:22:33:44:55 · Example") })
	if !w.shows("2 / 10") || !w.shows("RFC 5424") {
		t.Errorf("shows %q", w.texts())
	}
	w.press(key.NameDownArrow, 0)
	if p.side.msg.ID != "m2" {
		t.Errorf("Down opened %s", p.side.msg.ID)
	}
	w.press(key.NameEscape, 0)
	if p.side.msg != nil {
		t.Error("Escape left the message open")
	}
}

// Anonymous, nothing that leaves the window names anyone: neither what is
// drawn, copied nor exported. What is filtered by is the real value.
func TestAnonymousNothingLeavesTheWindowWithARealName(t *testing.T) {
	a := newFakeApp()
	w := openLogs(t, a, map[string]string{"anonymous": "true"}, messages(0, 6))
	p := &w.u.logs
	real := []string{"web-0", "10.4.2.", "10.9.9.9", "root"}
	clean := func(what, s string) {
		t.Helper()
		for _, r := range real {
			if strings.Contains(s, r) {
				t.Errorf("%s says %q: %s", what, r, s)
			}
		}
	}
	p.side.msg = p.rows[0].msg
	w.frame()
	w.frame()
	clean("the window", strings.Join(w.texts(), "\n"))

	p.table.Select("m0", "m1")
	p.menus.openRow(w.u, p.rows[0].msg, colHostname)
	for _, act := range p.menus.acts(p) {
		clean("the menu", act.item.Label)
	}
	for _, asJSON := range []bool{false, true} {
		p.copyPicked(w.gtx(), asJSON)
		w.frame()
		clean("the copy", w.clipboard())
	}
	p.export(p.messages(), "csv")
	w.until("the export", func() bool { return w.shows("Exported to /tmp/out.csv") })
	b, _ := json.Marshal(a.exports[0].msgs)
	if len(a.exports[0].msgs) != 6 || a.exports[0].zone != "UTC" {
		t.Errorf("exported %d messages in %q", len(a.exports[0].msgs), a.exports[0].zone)
	}
	clean("the export", string(b))

	p.menus.openRow(w.u, p.rows[1].msg, colHostname)
	for _, act := range p.menus.acts(p) {
		if act.item.Label == w.u.tr.T("log.filterHost") {
			act.do(w.gtx())
		}
	}
	if p.filter.Hostname != "web-01" {
		t.Errorf("filters by %q", p.filter.Hostname)
	}
}

func TestADateIsReadInTheZoneShown(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		typed string
		to    bool
		want  string
		ok    bool
	}{
		{"", false, "", true},
		{"2026-12-20 13:00", false, "2026-12-20T12:00:00Z", true},
		{"2026-12-20T13:00", true, "2026-12-20T12:01:00Z", true},
		{"2026-12-20", false, "2026-12-19T23:00:00Z", true},
		{"2026-12-20", true, "2026-12-20T23:00:00Z", true},
		{"yesterday", false, "", false},
	} {
		got, ok := readWall(c.typed, paris, c.to)
		if instant(got) != c.want || ok != c.ok {
			t.Errorf("%q: %s, %v; want %s, %v", c.typed, instant(got), ok, c.want, c.ok)
		}
	}
	// Shown and read back, a filter is the same.
	w := openLogs(t, newFakeApp(), map[string]string{"timezone": `{"mode":"manual","zone":"Europe/Paris"}`}, nil)
	b := &w.u.logs.bar
	f := models.FilterCriteria{DateFrom: "2026-12-20T12:00:00Z", DateTo: "2026-12-20T12:01:00Z", SearchMode: search.ModeText, SourceIP: "10.0.0.0/8"}
	b.show(f, w.u.zone)
	if got := b.criteria(models.FilterCriteria{}, w.u.zone); !sameFilter(got, f) || b.to.Text() != "2026-12-20 13:00" {
		t.Errorf("%+v became %+v, shown as %s", f, got, b.to.Text())
	}
}

// The two windows share the preferences: what one writes the other reads.
func TestTheColumnsAreTheWebviews(t *testing.T) {
	c := readColumns(map[string]string{
		"columns":        `{"timestamp":222,"hostname":5000,"nobody":3,"app":"wide"}`,
		"columns-hidden": `["app","nobody"]`,
		"column-order":   `["message","severity","nobody","message"]`,
	})
	if c.width[colTimestamp] != 222 || c.width[colHostname] != maxColumn || c.width[colApp] != 100 {
		t.Errorf("widths %v", c.width)
	}
	if !c.hidden[colApp] || c.shown() != columnCount-1 {
		t.Errorf("hidden %v", c.hidden)
	}
	if len(c.order) != columnCount || c.order[0] != colMessage || c.order[1] != colSeverity {
		t.Errorf("order %v", c.order)
	}
	again := readColumns(map[string]string{"columns": c.widthsText(), "columns-hidden": c.hiddenText(), "column-order": c.orderText()})
	if again.width != c.width || again.hidden != c.hidden || !slices.Equal(again.order, c.order) {
		t.Errorf("written and read back: %+v", again)
	}
	for _, broken := range []string{"", "null", "{", "[1,2]", `{"a":1}`, "3"} {
		got := readColumns(map[string]string{"columns": broken, "columns-hidden": broken, "column-order": broken})
		if want := columnsAtFirst(); got.width != want.width || len(got.order) != columnCount || got.shown() == 0 {
			t.Errorf("%q: %+v", broken, got)
		}
	}
	for i := range columnCount {
		c.toggle(i)
		c.hidden[i] = true
	}
	if c = readColumns(map[string]string{"columns-hidden": c.hiddenText()}); c.shown() != 1 {
		t.Errorf("every column hidden: %d shown", c.shown())
	}
}

// The webview reads the length of a saved filter's severities without asking
// whether it has any: every field is written, empty or not.
func TestASavedFilterIsWrittenWholeForTheWebview(t *testing.T) {
	a := newFakeApp()
	w := openLogs(t, a, nil, messages(0, 6))
	p := &w.u.logs
	p.bar.put(p, models.FilterCriteria{Hostname: "web-01"})
	w.click("Saved")
	p.bar.name.SetText("the web")
	w.frame()
	w.click("Save")
	w.until("the filter is kept", func() bool { return a.pref("saved-filters") != "" })
	var kept []struct {
		ID, Name string
		Criteria map[string]any
	}
	if err := json.Unmarshal([]byte(a.pref("saved-filters")), &kept); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"severities", "facilities", "hostname", "appName", "sourceIP", "search", "searchMode", "dateFrom", "dateTo"} {
		if v, ok := kept[0].Criteria[field]; !ok || v == nil {
			t.Errorf("%s is not written: %s", field, a.pref("saved-filters"))
		}
	}
	p.bar.put(p, models.FilterCriteria{})
	w.rows(6)
	w.click("the web")
	w.rows(2)
	if p.bar.naming || p.bar.host.Text() != "web-01" {
		t.Error("the filter chosen is not in its box, or the dialog is still there")
	}
	if got := readSavedFilters(map[string]string{"saved-filters": a.pref("saved-filters")}); len(got) != 1 || !sameFilter(got[0].Criteria, models.FilterCriteria{Hostname: "web-01", SearchMode: "text"}) {
		t.Errorf("read back %+v", got)
	}
}

// Every text the window can ask for is in English, which the others are held to.
func TestTheTextsAskedForExist(t *testing.T) {
	en, err := i18n.Load(os.DirFS("../../frontend/src/lib/i18n"), "en")
	if err != nil {
		t.Fatal(err)
	}
	src, err := exec.Command("sh", "-c", `cat $(ls *.go | grep -v _test)`).Output()
	if err != nil {
		t.Skip("no shell here:", err)
	}
	n := 0
	sections := map[string]bool{}
	for _, s := range strings.Fields("common nav statusBar server filter import log dashboard tls settings alerts encryption update warnings simulator anonymous notify close background sources storage backup recovery native") {
		sections[s] = true
	}
	for _, part := range regexp.MustCompile(`"([a-z][A-Za-z]+\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)"`).FindAllStringSubmatch(string(src), -1) {
		section, _, _ := strings.Cut(part[1], ".")
		if !sections[section] {
			continue // A file's name, a column's.
		}
		n++
		if !en.Has(part[1]) && !strings.HasSuffix(part[1], "_") { // The rest is a value's.
			t.Errorf("no text %s", part[1])
		}
	}
	if n < 60 {
		t.Errorf("only %d texts found", n)
	}
}

// BenchmarkLiveUnderFlow is a reading of ten thousand messages, five hundred
// of them new, through a search.
func BenchmarkLiveUnderFlow(b *testing.B) {
	var buf liveBuffer
	var v liveView
	buf.add(messages(0, liveMax))
	q := liveQuery{filter: models.FilterCriteria{Search: "password"}}
	v.build(buf.msgs, buf.first, q)
	n := liveMax
	for b.Loop() {
		b.StopTimer()
		batch := messages(n, n+500)
		n += 500
		b.StartTimer()
		buf.add(batch)
		v.build(buf.msgs, buf.first, q)
	}
}
