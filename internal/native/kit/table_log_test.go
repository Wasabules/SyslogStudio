package kit

import (
	"fmt"
	"image"
	"slices"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/unit"
)

// logTable is rows a page orders itself, as a log's are: "h…" is a heading.
type logTable struct {
	rows    []string
	version int
	widths  [3]int
	hidden  [3]bool
}

func logOf(from, to int) *logTable {
	l := &logTable{widths: [3]int{100, 80, 60}}
	for i := from; i < to; i++ {
		l.rows = append(l.rows, fmt.Sprint(i))
	}
	return l
}

func (l *logTable) model() TableModel {
	cols := make([]TableColumn, 3)
	for i := range cols {
		cols[i] = TableColumn{Title: "c", Width: unit.Dp(l.widths[i]), Resize: i < 2, Hidden: l.hidden[i]}
	}
	cols[2].Grow = 1
	return TableModel{
		Columns: cols, Rows: len(l.rows), Version: l.version, Ordered: true,
		Key:         func(i int) any { return l.rows[i] },
		Text:        func(i, _ int) string { return l.rows[i] },
		Heading:     func(i int) bool { return l.rows[i][0] == 'h' },
		DrawHeading: func(gtx C, i int) D { return D{Size: image.Pt(gtx.Constraints.Max.X, 28)} },
	}
}

func (h *harness) log(t *Table, l *logTable) func(C) D {
	return func(gtx C) D {
		gtx.Constraints.Min = gtx.Constraints.Max
		return h.th.Table(t, l.model()).Layout(gtx)
	}
}

// firstOnScreen is the first row on screen, and lastOnScreen the last: a list
// at its end is laid out from the last up.
func (t *Table) firstOnScreen(l *logTable) string {
	return l.rows[min(t.laid[0].i, t.laid[len(t.laid)-1].i)]
}
func (t *Table) lastOnScreen(l *logTable) string {
	return l.rows[max(t.laid[0].i, t.laid[len(t.laid)-1].i)]
}

// Following, the newest row stays on screen; scrolled away from the end, the
// rows being read stay where they are, as rows are added after them and let go
// before them, until they are themselves let go.
func TestATableOfALogFollowsOrStays(t *testing.T) {
	h := newHarness(300)
	var tb Table
	tb.Follow(true)
	l := logOf(0, 5)
	draw := h.log(&tb, l)
	h.frame(draw)
	h.frame(draw)
	next := func(from, to int) {
		l.rows = logOf(from, to).rows
		l.version++
		h.frame(draw)
		h.frame(draw)
	}
	next(0, 1000)
	if got := tb.lastOnScreen(l); got != "999" || !tb.AtEnd() {
		t.Fatalf("following, the last row on screen is %s", got)
	}
	next(200, 1200)
	if got := tb.lastOnScreen(l); got != "1199" {
		t.Fatalf("following, the last row on screen is %s", got)
	}

	tb.Select("600")
	tb.Show(tb.place("600"))
	h.frame(draw)
	first := tb.firstOnScreen(l)
	if tb.AtEnd() {
		t.Fatal("at the end after going to a row in the middle")
	}
	next(300, 1300)
	if got := tb.firstOnScreen(l); got != first {
		t.Errorf("the rows being read moved from %s to %s", first, got)
	}
	next(900, 1900)
	if got := tb.firstOnScreen(l); got != "900" {
		t.Errorf("the rows being read are gone: at %s, want the oldest left", got)
	}
	tb.ToEnd()
	h.frame(draw)
	if got := tb.lastOnScreen(l); got != "1899" {
		t.Errorf("back to the end: %s", got)
	}
}

// Fewer rows than fill the table are at its top, in the very frame a row
// comes: drawn once at the bottom, they jump with every message.
func TestAFollowedLogThatDoesNotFillTheTableStaysAtItsTop(t *testing.T) {
	h := newHarness(300)
	var tb Table
	tb.Follow(true)
	l := logOf(0, 0)
	draw := h.log(&tb, l)
	h.frame(draw)
	for n := 1; n <= 8; n++ {
		l.rows = logOf(0, n).rows
		l.version++
		h.frame(draw)
		// Just under the headers.
		h.click(image.Pt(150, 40))
		evs := tb.Update(h.gtx)
		if len(evs) != 1 || evs[0].Row != 0 {
			t.Fatalf("with %d rows, a press at the top reads %+v", n, evs)
		}
		// A row pressed holds the list; it is to follow the next.
		tb.ToEnd()
	}
}

// Walking the rows with the keys stops the following: the row reached would be
// pushed off the screen by the next to come.
func TestTheKeysStopTheFollowing(t *testing.T) {
	h := newHarness(300)
	var tb Table
	tb.Follow(true)
	l := logOf(0, 500)
	draw := h.log(&tb, l)
	h.frame(draw)
	h.frame(draw)
	tb.Update(h.gtx)
	tb.Focus(h.gtx)
	tb.Select("499")
	h.frame(draw)
	h.r.Queue(key.Event{Name: key.NameUpArrow, State: key.Press})
	tb.Update(h.gtx)
	h.frame(draw)
	l.rows, l.version = logOf(0, 600).rows, 1
	h.frame(draw)
	if tb.Cursor() != 498 || tb.lastOnScreen(l) == "599" {
		t.Errorf("cursor %d, last on screen %s", tb.Cursor(), tb.lastOnScreen(l))
	}
}

// A log has an order of its own: a third press on a header gives it back.
func TestOrderedElsewhereAHeaderSortsBothWaysThenNot(t *testing.T) {
	h := newHarness(300)
	var tb Table
	l := logOf(0, 3)
	draw := h.log(&tb, l)
	h.frame(draw)
	for i, want := range []TableSort{{On: true, Col: 1, Desc: true}, {On: true, Col: 1}, {}} {
		h.click(image.Pt(140, 10))
		if evs := tb.Update(h.gtx); len(evs) != 1 || evs[0].Kind != TableSorted || tb.Sort != want {
			t.Errorf("press %d: %+v, %+v", i+1, evs, tb.Sort)
		}
		h.frame(draw)
	}
	if !slices.Equal(tb.Rows(), []int{0, 1, 2}) {
		t.Errorf("the table ordered the rows itself: %v", tb.Rows())
	}
}

// A heading is pressed, and neither selected, walked onto nor taken by a
// range.
func TestHeadingsAreNotRows(t *testing.T) {
	h := newHarness(300)
	var tb Table
	l := &logTable{rows: []string{"hA", "1", "2", "hB", "3", "hC"}, widths: [3]int{100, 80, 60}}
	draw := h.log(&tb, l)
	h.frame(draw)
	y := 28 // the header's height
	h.click(image.Pt(50, y+10))
	if evs := tb.Update(h.gtx); len(evs) != 1 || evs[0].Kind != TableHeading || evs[0].Row != 0 || len(tb.Selection()) != 0 {
		t.Fatalf("a heading pressed: %+v, selected %v", evs, tb.Selection())
	}
	press := func(name key.Name, mods key.Modifiers) {
		h.r.Queue(key.Event{Name: name, Modifiers: mods, State: key.Press})
		tb.Update(h.gtx)
		h.frame(draw)
	}
	tb.Focus(h.gtx)
	h.frame(draw)
	press(key.NameHome, 0)
	if got := tb.Cursor(); got != 1 {
		t.Errorf("Home went to row %d", got)
	}
	press(key.NameDownArrow, 0)
	press(key.NameDownArrow, 0)
	if got := tb.Cursor(); got != 4 {
		t.Errorf("Down from the last of a group went to row %d", got)
	}
	press(key.NameDownArrow, 0)
	if got := tb.Cursor(); got != 4 {
		t.Errorf("Down from the last row went to row %d", got)
	}
	press(key.NameHome, key.ModShift)
	if got := tb.Selection(); !slices.Equal(got, []int{1, 2, 4}) {
		t.Errorf("a range over a heading: %v", got)
	}
	press("A", key.ModShortcut)
	if got := tb.Selection(); !slices.Equal(got, []int{1, 2, 4}) {
		t.Errorf("Ctrl+A: %v", got)
	}
	l.rows, l.version = []string{"hA", "hB"}, 1
	h.frame(draw)
	press(key.NameDownArrow, 0) // Nothing but headings: nowhere to go.
	if got := tb.Cursor(); got != -1 {
		t.Errorf("walked onto the heading %d", got)
	}
}

// The edge of a header says the width it is dragged to, and that it was
// pressed twice; a column hidden takes no room and is not found by a press.
func TestAColumnIsDraggedWiderFittedAndHidden(t *testing.T) {
	h := newHarness(400)
	var tb Table
	l := logOf(0, 3)
	draw := h.log(&tb, l)
	h.frame(draw)
	at := func(kind pointer.Kind, x int, when time.Duration) []TableEvent {
		h.r.Queue(pointer.Event{Kind: kind, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(float32(x), 10), Time: when})
		evs := tb.Update(h.gtx)
		for _, e := range evs {
			if e.Kind == TableResize {
				l.widths[e.Col] = int(e.Width)
			}
		}
		h.frame(draw)
		return evs
	}
	tb.Update(h.gtx) // The table is then listening.
	h.frame(draw)
	at(pointer.Press, 100, time.Second)
	at(pointer.Move, 130, time.Second)
	at(pointer.Move, 150, time.Second)
	evs := at(pointer.Release, 150, time.Second)
	if len(evs) != 1 || evs[0].Kind != TableResized || evs[0].Col != 0 || evs[0].Width < 145 || evs[0].Width > 155 {
		t.Fatalf("dragged 50 px: %+v", evs)
	}
	if tb.Sort.On || tb.edges[1] != l.widths[0] {
		t.Errorf("sorted %+v, edges %v", tb.Sort, tb.edges)
	}
	x := tb.edges[1]
	at(pointer.Press, x, 5*time.Second)
	at(pointer.Release, x, 5*time.Second)
	if evs := at(pointer.Press, x, 5*time.Second+100*time.Millisecond); len(evs) != 1 || evs[0].Kind != TableFit || evs[0].Col != 0 {
		t.Errorf("pressed twice: %+v", evs)
	}
	at(pointer.Release, x, 6*time.Second)

	l.hidden[0] = true
	h.frame(draw)
	if want := []int{0, 0, 80, 400}; !slices.Equal(tb.edges, want) {
		t.Errorf("the first column hidden, edges %v, want %v", tb.edges, want)
	}
	h.click(image.Pt(20, rowY(0)))
	if evs := tb.Update(h.gtx); len(evs) != 1 || evs[0].Col != 1 {
		t.Errorf("a press on the first column shown: %+v", evs)
	}
	l.hidden = [3]bool{false, false, true}
	l.widths = [3]int{100, 80, 60}
	h.frame(draw)
	if want := []int{0, 100, 400, 400}; !slices.Equal(tb.edges, want) {
		t.Errorf("the growing column hidden, edges %v, want %v", tb.edges, want)
	}
}
