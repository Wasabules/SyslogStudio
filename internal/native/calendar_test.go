package native

import (
	"image"
	"testing"
	"time"

	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/io/semantic"
)

// openDate presses one of the bar's date boxes, the only fields but the search
// after the three before them.
func (w *window) openDate(to bool) {
	w.t.Helper()
	var fields []image.Rectangle
	var walk func(input.SemanticNode)
	walk = func(n input.SemanticNode) {
		if n.Desc.Class == semantic.Editor {
			fields = append(fields, n.Desc.Bounds)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(w.r.AppendSemantics(nil)[0])
	// The search is last, the bounds before it.
	at := len(fields) - 3
	if to {
		at++
	}
	if at < 0 {
		w.t.Fatalf("%d fields", len(fields))
	}
	w.clickAt(fields[at].Min.X+2, (fields[at].Min.Y+fields[at].Max.Y)/2)
	if w.u.logs.bar.toDay.IsOpen() != to || w.u.logs.bar.fromDay.IsOpen() == to {
		w.t.Fatal("the press did not open the calendar of that date, and that one alone")
	}
}

// The dates are chosen in a calendar, a day then a time, each applied at once,
// and going from one date to the other takes one press.
func TestTheDatesAreChosenInACalendar(t *testing.T) {
	w := openLogs(t, newFakeApp(), map[string]string{"timezone": `{"mode":"iana","zone":"Europe/Paris"}`}, messages(0, 3))
	b, p := &w.u.logs.bar, &w.u.logs
	zone, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip(err)
	}
	w.u.zone = zone
	b.from.SetText("2026-12-05")
	w.frame()
	w.openDate(false)
	if !b.fromDay.IsOpen() || !w.shows("December 2026") {
		t.Fatalf("no calendar on the month typed: %q", w.texts())
	}
	w.click("20")
	if got := b.from.Text(); got != "2026-12-20 00:00" || !b.fromDay.IsOpen() {
		t.Errorf("a day chosen gives %q", got)
	}
	// Midnight in Paris.
	if p.filter.DateFrom != "2026-12-19T23:00:00Z" {
		t.Errorf("filtered from %q", p.filter.DateFrom)
	}
	w.openDate(true)
	w.click("Today")
	if want := time.Now().In(zone).Format("2006-01-02") + " 23:59"; b.to.Text() != want {
		t.Errorf("until today gives %q, want %q", b.to.Text(), want)
	}
	w.clickLast("Clear") // The bar has one of its own, for the messages.
	if b.to.Text() != "" || p.filter.DateTo != "" || b.toDay.IsOpen() {
		t.Errorf("cleared, there is %q left", b.to.Text())
	}

	// Escape closes it, and nothing under it.
	p.goTo(1)
	w.openDate(false)
	w.press(key.NameEscape, 0)
	if b.picking() || p.side.msg == nil {
		t.Error("Escape did not close the calendar alone")
	}
}

// What a date box's calendar shows is the minute the box names; for an upper
// bound, the last of what it names.
func TestTheMinuteACalendarShows(t *testing.T) {
	for _, tt := range []struct {
		typed string
		to    bool
		want  string
	}{
		{"2026-12-20", false, "2026-12-20 00:00"},
		{"2026-12-20", true, "2026-12-20 23:59"},
		{"2026-12-20 12:00", true, "2026-12-20 12:00"},
		{"2026-12-20 12:00:30", true, "2026-12-20 12:00"},
		{"soon", true, "0001-01-01 00:00"},
	} {
		if got := shownDate(tt.typed, tt.to).Format(wall); got != tt.want {
			t.Errorf("%q shows %s, want %s", tt.typed, got, tt.want)
		}
	}
}
