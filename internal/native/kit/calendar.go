package kit

import (
	"fmt"
	"image"
	"strconv"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"SyslogStudio/internal/native/icon"
)

// Calendar is the state of a date field's calendar: opened by a press on the
// field, or by the down arrow in it, closed by one anywhere else or by Escape, and left open by a choice,
// since a day is often followed by a time. The field can be typed in all
// along.
//
// The dates it deals in are what a clock on the wall says, carried in UTC:
// which instant that is belongs to whoever knows the time zone.
type Calendar struct {
	open    bool
	field   int // the tag presses on the field are read on
	outside int
	at      image.Point // where the field is in the window, once pressed

	month time.Time // the first day of the month shown
	last  time.Time // the value the month was last moved for

	prev, next   widget.Clickable
	today, clear widget.Clickable
	days         [6 * 7]widget.Clickable
	hours        [24]widget.Clickable
	minutes      [60]widget.Clickable
	hourList     widget.List
	minuteList   widget.List
	center       bool // the times are to be scrolled to the one chosen
}

func (k *Calendar) IsOpen() bool { return k.open }
func (k *Calendar) Close()       { k.open = false }

// CalendarStyle draws a date field and its calendar.
type CalendarStyle struct {
	Field FieldStyle
	th    *Theme
	k     *Calendar

	// Value is the date the field holds, zero for none; Now is today's.
	Value, Now time.Time
	// Hour and Minute are what a day chosen where there was no date gets: the
	// start of the day for a lower bound, its last minute for an upper one.
	Hour, Minute int
	// Title is the month's name, Days the columns' titles from Sunday, and
	// First the day a week starts on.
	Title        func(time.Time) string
	Days         [7]string
	First        time.Weekday
	Today, Clear string
}

// Calendar is a date field over f's editor.
func (th *Theme) Calendar(k *Calendar, f FieldStyle) CalendarStyle {
	return CalendarStyle{Field: f, th: th, k: k}
}

// Update reads what was chosen since the last frame: chosen is false when
// nothing was, and the value zero when the date was cleared. The page calls it
// before it reads its own keys, whose Escape an open calendar takes.
func (s CalendarStyle) Update(gtx C) (value time.Time, chosen bool) {
	k := s.k
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &k.outside, Kinds: pointer.Press})
		if !ok {
			break
		}
		if _, ok := ev.(pointer.Event); ok {
			k.open = false
		}
	}
	// After the press outside, which one on the field is too: it stays open.
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &k.field, Kinds: pointer.Press})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok {
			k.at = s.th.pressAt.Sub(e.Position.Round())
			s.show()
		}
	}
	for {
		ev, ok := gtx.Event(key.Filter{Focus: s.Field.ed, Name: key.NameDownArrow})
		if !ok {
			break
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			s.show()
		}
	}
	if !k.open {
		return time.Time{}, false
	}
	for {
		ev, ok := gtx.Event(key.Filter{Name: key.NameEscape})
		if !ok {
			break
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			k.open = false
		}
	}
	if !s.Value.IsZero() && !s.Value.Equal(k.last) {
		// Typed, or chosen: the month shown is its own.
		k.last, k.month, k.center = s.Value, monthOf(s.Value), true
	}
	if k.prev.Clicked(gtx) {
		k.month = k.month.AddDate(0, -1, 0)
	}
	if k.next.Clicked(gtx) {
		k.month = k.month.AddDate(0, 1, 0)
	}
	if k.clear.Clicked(gtx) {
		k.open, k.last = false, time.Time{}
		return time.Time{}, true
	}

	hour, minute := s.Hour, s.Minute
	day := s.Now
	if !s.Value.IsZero() {
		day, hour, minute = s.Value, s.Value.Hour(), s.Value.Minute()
	}
	if k.today.Clicked(gtx) {
		day, chosen = s.Now, true
	}
	for i := range k.days {
		if k.days[i].Clicked(gtx) {
			day, chosen = s.start().AddDate(0, 0, i), true
		}
	}
	for i := range k.hours {
		if k.hours[i].Clicked(gtx) {
			hour, chosen = i, true
			if s.Value.IsZero() {
				minute = 0 // The hour alone was asked for.
			}
		}
	}
	for i := range k.minutes {
		if k.minutes[i].Clicked(gtx) {
			minute, chosen = i, true
		}
	}
	if !chosen {
		return time.Time{}, false
	}
	value = time.Date(day.Year(), day.Month(), day.Day(), hour, minute, 0, 0, time.UTC)
	k.last, k.month = value, monthOf(value)
	return value, true
}

func (s CalendarStyle) show() {
	k := s.k
	if k.open {
		return
	}
	k.open, k.center, k.last = true, true, s.Value
	k.month = monthOf(s.Now)
	if !s.Value.IsZero() {
		k.month = monthOf(s.Value)
	}
}

func monthOf(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// start is the first day drawn: of the week the month starts in.
func (s CalendarStyle) start() time.Time {
	back := (int(s.k.month.Weekday()) - int(s.First) + 7) % 7
	return s.k.month.AddDate(0, 0, -back)
}

// Layout draws the field and, over everything else, the calendar when it is
// open.
func (s CalendarStyle) Layout(gtx C) D {
	k := s.k
	m := op.Record(gtx.Ops)
	dims := s.Field.Layout(gtx)
	call := m.Stop()
	// The field inside the area, so that its own handler sees the press too.
	area := clip.Rect{Max: dims.Size}.Push(gtx.Ops)
	event.Op(gtx.Ops, &k.field)
	call.Add(gtx.Ops)
	side := gtx.Dp(14)
	off := op.Offset(image.Pt(dims.Size.X-side-gtx.Dp(8), (dims.Size.Y-side)/2)).Push(gtx.Ops)
	icon.Layout(gtx, "calendar", 14, s.th.C.Muted)
	off.Pop()
	area.Pop()
	if k.open {
		m := op.Record(gtx.Ops)
		s.popover(gtx, dims.Size)
		op.Defer(gtx.Ops, m.Stop())
	}
	return dims
}

const (
	dayWide, dayHigh = unit.Dp(36), unit.Dp(28)
	timeWide         = unit.Dp(44)
)

func (s CalendarStyle) popover(gtx C, field image.Point) {
	k, c := s.k, s.th.C
	// A press outside closes it and still reaches what is there: going from
	// one date to the other is one press, not two.
	far := 1 << 20
	pass := pointer.PassOp{}.Push(gtx.Ops)
	around := clip.Rect{Min: image.Pt(-far, -far), Max: image.Pt(far, far)}.Push(gtx.Ops)
	event.Op(gtx.Ops, &k.outside)
	around.Pop()
	pass.Pop()

	gtx.Constraints = layout.Constraints{Max: image.Pt(1<<16, 1<<16)}
	m := op.Record(gtx.Ops)
	dims := layout.UniformInset(10).Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(s.head),
			layout.Rigid(layout.Spacer{Height: 6}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{}.Layout(gtx,
					layout.Rigid(s.grid),
					layout.Rigid(layout.Spacer{Width: 10}.Layout),
					layout.Rigid(func(gtx C) D { return s.times(gtx, &k.hourList, k.hours[:], s.Value.Hour()) }),
					layout.Rigid(layout.Spacer{Width: 4}.Layout),
					layout.Rigid(func(gtx C) D { return s.times(gtx, &k.minuteList, k.minutes[:], s.Value.Minute()) }),
				)
			}),
		)
	})
	call := m.Stop()
	k.center = false

	// Under the field, and turned back from an edge of the window it would
	// cross.
	p := image.Pt(0, field.Y+gtx.Dp(4))
	if win := s.th.window; win != (image.Point{}) {
		at, margin := k.at, gtx.Dp(4)
		if over := at.X + dims.Size.X + margin - win.X; over > 0 {
			p.X = -min(over, at.X)
		}
		if at.Y+p.Y+dims.Size.Y > win.Y && at.Y > dims.Size.Y {
			p.Y = -dims.Size.Y - gtx.Dp(4)
		}
	}
	defer op.Offset(p).Push(gtx.Ops).Pop()
	r := image.Rectangle{Max: dims.Size}
	Fill(gtx, Wash(RGB(0), 0.18), r.Add(image.Pt(0, gtx.Dp(3))), gtx.Dp(6))
	Fill(gtx, c.Card, r, gtx.Dp(6))
	Outline(gtx, c.Border, r, gtx.Dp(6), gtx.Dp(1))
	area := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, k) // What is pressed between two days goes nowhere.
	area.Pop()
	call.Add(gtx.Ops)
}

// head is the month between the ways to the one before and the one after, and
// the two shortcuts.
func (s CalendarStyle) head(gtx C) D {
	k, c := s.k, s.th.C
	gtx.Constraints.Max.X = 7*gtx.Dp(dayWide) + 2*gtx.Dp(timeWide) + gtx.Dp(14)
	gtx.Constraints.Min.X = gtx.Constraints.Max.X
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
		layout.Rigid(s.th.IconButton(&k.prev, "chevron-left").Layout),
		layout.Rigid(s.th.IconButton(&k.next, "chevron-right").Layout),
		layout.Rigid(layout.Spacer{Width: 8}.Layout),
		layout.Flexed(1, s.th.Label(14, c.Text, s.Title(k.month)).Bold().Layout),
		layout.Rigid(s.th.Button(&k.today, Tertiary, s.Today).Smaller().Layout),
		layout.Rigid(layout.Spacer{Width: 6}.Layout),
		layout.Rigid(s.th.Button(&k.clear, Tertiary, s.Clear).Smaller().Off(s.Value.IsZero() && s.Field.ed.Len() == 0).Layout),
	)
}

func (s CalendarStyle) grid(gtx C) D {
	k, c := s.k, s.th.C
	w, h := gtx.Dp(dayWide), gtx.Dp(dayHigh)
	at := func(col, row int, draw layout.Widget) {
		defer op.Offset(image.Pt(col*w, row*h)).Push(gtx.Ops).Pop()
		g := gtx
		g.Constraints = layout.Exact(image.Pt(w, h))
		draw(g)
	}
	for i := range 7 {
		at(i, 0, func(gtx C) D {
			return middle(gtx, s.th.Label(11, c.Muted, s.Days[(int(s.First)+i)%7]).Layout)
		})
	}
	start := s.start()
	for i := range k.days {
		day := start.AddDate(0, 0, i)
		at(i%7, 1+i/7, func(gtx C) D {
			return s.cell(gtx, &k.days[i], strconv.Itoa(day.Day()),
				!s.Value.IsZero() && sameDay(day, s.Value), sameDay(day, s.Now), day.Month() != k.month.Month())
		})
	}
	return D{Size: image.Pt(7*w, 7*h)}
}

func sameDay(a, b time.Time) bool {
	return a.Year() == b.Year() && a.YearDay() == b.YearDay()
}

// times is a column of the hours or of the minutes.
func (s CalendarStyle) times(gtx C, l *widget.List, clicks []widget.Clickable, chosen int) D {
	high := gtx.Dp(dayHigh)
	size := image.Pt(gtx.Dp(timeWide), 7*high)
	l.Axis = layout.Vertical
	if s.k.center {
		l.Position = layout.Position{First: max(0, min(chosen-3, len(clicks)-7)), BeforeEnd: true}
	}
	gtx.Constraints = layout.Exact(size)
	body := material.List(s.th.mat, l)
	body.AnchorStrategy = material.Overlay
	return body.Layout(gtx, len(clicks), func(gtx C, i int) D {
		gtx.Constraints = layout.Exact(image.Pt(size.X-gtx.Dp(10), high)) // beside the scroll bar
		return s.cell(gtx, &clicks[i], fmt.Sprintf("%02d", i), !s.Value.IsZero() && i == chosen, false, false)
	})
}

// cell is a day, an hour or a minute.
func (s CalendarStyle) cell(gtx C, click *widget.Clickable, label string, on, now, faded bool) D {
	c := s.th.C
	return click.Layout(gtx, func(gtx C) D {
		size := gtx.Constraints.Max
		r := image.Rectangle{Max: size}.Inset(gtx.Dp(1))
		fg := c.Text
		if faded {
			fg = c.Muted
		}
		switch {
		case on:
			fg = c.OnFill
			Fill(gtx, c.Fill, r, gtx.Dp(4))
		case click.Hovered():
			Fill(gtx, c.Hover(), r, gtx.Dp(4))
		}
		if now && !on {
			Outline(gtx, c.Accent, r, gtx.Dp(4), gtx.Dp(1))
		}
		middle(gtx, s.th.Label(unit.Sp(s.th.TextSize-1), fg, label).Layout)
		if gtx.Focused(click) {
			Outline(gtx, c.Accent, r, gtx.Dp(4), gtx.Dp(2))
		}
		pointer.CursorPointer.Add(gtx.Ops)
		return D{Size: size}
	})
}

// middle centres a label both ways in the room given.
func middle(gtx C, w layout.Widget) D {
	return layout.Center.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Min = image.Point{}
		return w(gtx)
	})
}
