package native

import (
	"image"
	"image/color"
	"strconv"
	"strings"
	"sync"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"SyslogStudio/internal/native/kit"
)

// What the pages other than the log are made of: columns of labelled controls,
// notes, lists of cards.

// clicks are the buttons of a list, by what each acts on.
type clicks map[string]*widget.Clickable

func (c *clicks) of(key string) *widget.Clickable {
	if *c == nil {
		*c = clicks{}
	}
	if (*c)[key] == nil {
		(*c)[key] = new(widget.Clickable)
	}
	return (*c)[key]
}

// ask has a goroutine get something from the application, and then has it on
// the goroutine that draws.
func ask[T any](u *ui, get func() T, then func(T)) {
	go func() {
		v := get()
		u.box.post(func() { then(v) })
	}()
}

// do runs something that may fail, and says the error unless done takes it.
func (u *ui) do(work func() error, done func(error)) { go u.finish(work, done) }

func (u *ui) finish(work func() error, done func(error)) {
	err := work()
	u.box.post(func() {
		if done != nil {
			done(err)
		} else if err != nil {
			u.say(err.Error(), kit.StateBad)
		}
	})
}

// save is do for what keeps a setting: one after the other, as they were
// changed. On goroutines of their own, two changes in a row could arrive the
// other way round, and the older one stay.
func (u *ui) save(work func() error, done func(error)) {
	u.saves.add(func() { u.finish(work, done) })
}

// queue runs what it is given in the order it was, away from the caller. Its
// goroutine ends with the last of it.
type queue struct {
	mu      sync.Mutex
	waiting []func()
	running bool
	changes int // How many it was given that change something.
}

func (q *queue) add(work func()) {
	q.mu.Lock()
	q.changes++
	q.mu.Unlock()
	q.push(work)
}

func (q *queue) changed() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.changes
}

// read is ask for what a page shows and lets one change. It waits for the
// changes made before it, and asks again when there was one since: an answer
// from before a change, shown after it, would undo it on screen, and for good
// with the next thing saved from there.
func read[T any](u *ui, get func() T, then func(T)) {
	was := u.saves.changed()
	u.saves.push(func() {
		v := get()
		u.box.post(func() {
			if u.saves.changed() != was {
				read(u, get, then)
				return
			}
			then(v)
		})
	})
}

func (q *queue) push(work func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = append(q.waiting, work)
	if !q.running {
		q.running = true
		go q.run()
	}
}

func (q *queue) run() {
	for {
		q.mu.Lock()
		if len(q.waiting) == 0 {
			q.running = false
			q.mu.Unlock()
			return
		}
		work := q.waiting[0]
		q.waiting = q.waiting[1:]
		q.mu.Unlock()
		work()
	}
}

// column is one above another, as wide as there is room for. A nil is left
// out, with its gap.
func column(gap unit.Dp, ws ...layout.Widget) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
		var children []layout.FlexChild
		for _, w := range ws {
			if w == nil {
				continue
			}
			if len(children) > 0 {
				children = append(children, layout.Rigid(layout.Spacer{Height: gap}.Layout))
			}
			children = append(children, layout.Rigid(w))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
	}
}

// line is side by side, each its own width, on as many rows as it takes.
func line(gap unit.Dp, ws ...layout.Widget) layout.Widget {
	return func(gtx C) D {
		var kept []layout.Widget
		for _, w := range ws {
			if w != nil {
				kept = append(kept, w)
			}
		}
		if len(kept) == 0 {
			return D{}
		}
		return kit.Flow(gtx, gap, kept...)
	}
}

// ends is one thing at the left, taking the room there is, and one at the
// right.
func ends(left, right layout.Widget) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx C) D {
				gtx.Constraints.Min = image.Point{}
				d := left(gtx)
				d.Size.X = max(d.Size.X, gtx.Constraints.Max.X)
				return d
			}),
			layout.Rigid(layout.Spacer{Width: 12}.Layout),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min = image.Point{}
				return right(gtx)
			}),
		)
	}
}

// sideBySide shares the width, or puts one above another when a part would be
// narrower than least.
func sideBySide(gap, least unit.Dp, ws ...layout.Widget) layout.Widget {
	return func(gtx C) D {
		if gtx.Constraints.Max.X < len(ws)*gtx.Dp(least)+(len(ws)-1)*gtx.Dp(gap) {
			return column(gap, ws...)(gtx)
		}
		var children []layout.FlexChild
		for i, w := range ws {
			if i > 0 {
				children = append(children, layout.Rigid(layout.Spacer{Width: gap}.Layout))
			}
			children = append(children, layout.Flexed(1, func(gtx C) D {
				gtx.Constraints.Min.Y = 0
				return w(gtx)
			}))
		}
		return layout.Flex{}.Layout(gtx, children...)
	}
}

// labelled is a control with its name before it, or above it where there is
// little room.
func (u *ui) labelled(name string, w layout.Widget) layout.Widget {
	return func(gtx C) D {
		label := u.th.Label(12, u.th.C.TextLight, name).Wrapped(3).Layout
		if gtx.Constraints.Max.X < gtx.Dp(340) {
			return column(4, label, w)(gtx)
		}
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(150)
				gtx.Constraints.Max.X = gtx.Constraints.Min.X
				return label(gtx)
			}),
			layout.Rigid(layout.Spacer{Width: 10}.Layout),
			layout.Flexed(1, w),
		)
	}
}

// heading is a page's or a part's title, hint what is said under a control.
func (u *ui) heading(s string) layout.Widget { return u.th.Label(14, u.th.C.Text, s).Bold().Layout }

func (u *ui) hint(s string) layout.Widget {
	return u.th.Label(11, u.th.C.Muted, s).Wrapped(12).Layout
}

func (u *ui) para(s string) layout.Widget {
	return u.th.Label(12, u.th.C.TextLight, s).Wrapped(20).Layout
}

// empty says a list holds nothing.
func (u *ui) empty(s string) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.UniformInset(14).Layout(gtx, func(gtx C) D {
			return layout.Center.Layout(gtx, u.th.Label(12, u.th.C.Muted, s).Wrapped(4).Layout)
		})
	}
}

// note is a paragraph on a tint of its state's colour, with what can be done
// about it, if anything, under it.
func (u *ui) note(kind kit.State, s string, actions ...layout.Widget) layout.Widget {
	return func(gtx C) D {
		col := u.th.C.Kind(kind)
		gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
		m := op.Record(gtx.Ops)
		dims := layout.Inset{Left: 12, Right: 12, Top: 8, Bottom: 8}.Layout(gtx, func(gtx C) D {
			return column(8, u.th.Label(12, u.th.C.Text, s).Wrapped(20).Layout, orNil(len(actions) > 0, line(8, actions...)))(gtx)
		})
		call := m.Stop()
		r := image.Rectangle{Max: dims.Size}
		kit.Fill(gtx, kit.Wash(col, 0.12), r, gtx.Dp(4))
		paint.FillShape(gtx.Ops, col, clip.Rect{Max: image.Pt(gtx.Dp(3), r.Max.Y)}.Op())
		call.Add(gtx.Ops)
		return dims
	}
}

// marked is w with a line of a colour down its left edge.
func marked(w layout.Widget, col color.NRGBA) layout.Widget {
	return func(gtx C) D {
		d := w(gtx)
		kit.Fill(gtx, col, image.Rect(0, 0, gtx.Dp(3), d.Size.Y), gtx.Dp(1))
		return d
	}
}

// orNil is w when it is to be shown.
func orNil(shown bool, w layout.Widget) layout.Widget {
	if !shown {
		return nil
	}
	return w
}

// card is kit's Card as wide as its column.
func (u *ui) card(w layout.Widget) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return u.th.Card(gtx, 12, w)
	}
}

// chip is .rule-tag: a value on the cell's colour.
func (u *ui) chip(s string, col color.NRGBA) layout.Widget {
	return func(gtx C) D {
		m := op.Record(gtx.Ops)
		gtx.Constraints.Min = image.Point{}
		dims := layout.Inset{Left: 6, Right: 6, Top: 2, Bottom: 2}.Layout(gtx, u.th.Code(10, col, s).Layout)
		call := m.Stop()
		kit.Fill(gtx, u.th.C.Cell, image.Rectangle{Max: dims.Size}, gtx.Dp(3))
		call.Add(gtx.Ops)
		return dims
	}
}

// scrolled is a page of parts taller than the window, laying out those on
// screen alone.
func (u *ui) scrolled(gtx C, list *widget.List, gap unit.Dp, parts []layout.Widget) D {
	list.Axis = layout.Vertical
	kept := parts[:0:0]
	for _, p := range parts {
		if p != nil {
			kept = append(kept, p)
		}
	}
	style := material.List(u.th.Material(), list)
	style.AnchorStrategy = material.Overlay
	return style.Layout(gtx, len(kept), func(gtx C, i int) D {
		in := layout.Inset{Left: 16, Right: 16, Top: gap / 2, Bottom: gap / 2}
		if i == 0 {
			in.Top = 16
		}
		if i == len(kept)-1 {
			in.Bottom = 16
		}
		return in.Layout(gtx, func(gtx C) D {
			gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
			return kept[i](gtx)
		})
	})
}

// bar is a proportion of the width in a colour, over its track.
func (u *ui) bar(share float64, height unit.Dp, col color.NRGBA) layout.Widget {
	return func(gtx C) D {
		size := image.Pt(gtx.Constraints.Max.X, gtx.Dp(height))
		r := image.Rectangle{Max: size}
		kit.Fill(gtx, u.th.C.Bg, r, gtx.Dp(3))
		if share > 0 {
			r.Max.X = max(gtx.Dp(2), int(min(share, 1)*float64(size.X)))
			kit.Fill(gtx, col, r, min(gtx.Dp(3), r.Max.X/2))
		}
		return D{Size: size}
	}
}

// confirm is a question before something that cannot be undone.
type confirm struct {
	dlg         kit.Dialog
	yes, no     widget.Clickable
	title, text string
	word        string
	do          func()
}

// ask opens it. do runs on the goroutine that draws.
func (q *confirm) ask(title, text, word string, do func()) {
	q.title, q.text, q.word, q.do = title, text, word, do
}

func (q *confirm) update(gtx C, u *ui) {
	if q.do == nil {
		return
	}
	switch {
	case q.yes.Clicked(gtx):
		do := q.do
		q.do = nil
		do()
	case q.no.Clicked(gtx), q.dlg.Dismissed(gtx), u.escaped(gtx, &q.dlg):
		q.do = nil
	}
}

func (q *confirm) layout(gtx C, u *ui) {
	q.update(gtx, u)
	if q.do == nil {
		return
	}
	u.shown = append(u.shown, &q.dlg)
	u.th.Dialog(&q.dlg, q.title).WithIcon("triangle-alert").Wide(460).Fitted().Layout(gtx,
		func(gtx C) D { return layout.UniformInset(18).Layout(gtx, u.para(q.text)) },
		atRight(line(8,
			u.th.Button(&q.no, kit.Secondary, u.tr.T("alerts.cancel")).Layout,
			u.th.Button(&q.yes, kit.Danger, q.word).Layout)))
}

// atRight is w against the right edge: a form's buttons.
func atRight(w layout.Widget) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min = image.Pt(gtx.Constraints.Max.X, 0)
		return layout.E.Layout(gtx, w)
	}
}

// escaped says whether Escape was pressed for dialog d, wherever the focus is:
// for the one on top alone, or for the page, a nil, when there is none.
func (u *ui) escaped(gtx C, d *kit.Dialog) bool {
	if u.onTop() != d {
		return false
	}
	pressed := false
	for {
		ev, ok := gtx.Event(key.Filter{Name: key.NameEscape})
		if !ok {
			return pressed
		}
		if e, ok := ev.(key.Event); ok && e.State == key.Press {
			pressed = true
		}
	}
}

// onTop is the dialog over the others, nil for none, as of the last frame.
func (u *ui) onTop() *kit.Dialog {
	if len(u.wasShown) == 0 {
		return nil
	}
	return u.wasShown[len(u.wasShown)-1]
}

// submitted reads one-line fields and says whether Enter was pressed in one;
// changed, whether any was typed in.
func submitted(gtx C, eds ...*widget.Editor) (enter, changed bool) {
	for _, e := range eds {
		e.SingleLine, e.Submit = true, true
		for {
			ev, ok := e.Update(gtx)
			if !ok {
				break
			}
			switch ev.(type) {
			case widget.SubmitEvent:
				enter = true
			case widget.ChangeEvent:
				changed = true
			}
		}
	}
	return enter, changed
}

// digits makes a field take figures only.
func digits(e *widget.Editor, n int) {
	e.SingleLine, e.Filter, e.MaxLen = true, "0123456789", n
}

// figure is what a field of figures holds, within bounds.
func figure(e *widget.Editor, least, most int) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(e.Text()))
	return n, err == nil && n >= least && n <= most
}
