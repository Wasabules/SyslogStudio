package native

import (
	"image"
	"image/color"

	"gioui.org/f32"
	"gioui.org/io/pointer"
	"gioui.org/io/system"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
)

// headerHeight is the header's while its controls fit one row.
const headerHeight = 48 // dp

// header is the window's top: the name, the listeners' controls when there is
// an application to control, and the window's own buttons where the platform
// draws none (loop says when). One bar for the three, as SnmpLens has it: a
// title bar over the controls would cost the list a row.
//
// What is not a control moves the window. The controls that do not fit go to a
// second row, so there is always some of it left at the right.
func (u *ui) header(gtx C, controls bool) D {
	c := u.th.C
	width, row := gtx.Constraints.Max.X, gtx.Dp(headerHeight)
	move := func(gtx C, w layout.Widget) D {
		if u.deco == nil {
			return w(gtx)
		}
		return u.deco.LayoutMove(gtx, w)
	}
	loose := func(w int) C {
		g := gtx
		g.Constraints = layout.Constraints{Max: image.Pt(max(w, 0), gtx.Constraints.Max.Y)}
		return g
	}

	m := op.Record(gtx.Ops)
	brand := u.brand(loose(width))
	brandCall := m.Stop()
	buttons, buttonsCall := D{}, op.CallOp{}
	if u.deco != nil {
		m = op.Record(gtx.Ops)
		g := loose(width)
		g.Constraints.Max.Y = row
		buttons = u.windowButtons(g)
		buttonsCall = m.Stop()
	}

	edge, gap := gtx.Dp(12), gtx.Dp(16)
	from := edge + brand.Size.X + gap
	to := width - buttons.Size.X - gtx.Dp(28)
	height, end := row, from
	var body D
	var bodyCall op.CallOp
	if controls {
		m = op.Record(gtx.Ops)
		body = u.serverControls(loose(to - from))
		bodyCall = m.Stop()
		height = max(row, body.Size.Y+gtx.Dp(14))
		end = from + body.Size.X
	}

	paint.FillShape(gtx.Ops, c.Cell, clip.Rect{Max: image.Pt(width, height)}.Op())
	paint.FillShape(gtx.Ops, c.Border, clip.Rect{Min: image.Pt(0, height-gtx.Dp(1)), Max: image.Pt(width, height)}.Op())
	for _, span := range [][2]int{{0, from}, {end, width - buttons.Size.X}} {
		at := op.Offset(image.Pt(span[0], 0)).Push(gtx.Ops)
		g := gtx
		g.Constraints = layout.Exact(image.Pt(max(span[1]-span[0], 0), height))
		move(g, func(gtx C) D { return D{Size: gtx.Constraints.Max} })
		at.Pop()
	}
	place := func(call op.CallOp, x, y int) {
		at := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
		call.Add(gtx.Ops)
		at.Pop()
	}
	place(brandCall, edge, (row-brand.Size.Y)/2)
	if controls {
		place(bodyCall, from, (height-body.Size.Y)/2)
	}
	if u.deco != nil {
		place(buttonsCall, width-buttons.Size.X, 0)
	}
	return D{Size: image.Pt(width, height)}
}

// brand is what the title bar said: which application this is, with the lamp
// that says whether it receives.
func (u *ui) brand(gtx C) D {
	col := u.th.C.Inactive
	if u.s.status.Running {
		col = u.th.C.Good
	}
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
		layout.Rigid(func(gtx C) D { return lamp(gtx, col, 9) }),
		layout.Rigid(layout.Spacer{Width: 8}.Layout),
		layout.Rigid(u.th.Label(14, u.th.C.Text, appName).Bold().Layout),
	)
}

// windowButtons are minimise, maximise and close, drawn as thin strokes in the
// muted colour; close turns to the danger colour under the pointer.
func (u *ui) windowButtons(gtx C) D {
	actions := []system.Action{system.ActionMinimize, system.ActionMaximize, system.ActionClose}
	children := make([]layout.FlexChild, 0, len(actions))
	for _, a := range actions {
		children = append(children, layout.Rigid(func(gtx C) D {
			click := u.deco.Clickable(a)
			return click.Layout(gtx, func(gtx C) D {
				size := image.Pt(gtx.Dp(46), gtx.Constraints.Max.Y)
				fg := u.th.C.Muted
				if click.Hovered() {
					bg := u.th.C.Hover()
					fg = u.th.C.Text
					if a == system.ActionClose {
						bg, fg = u.th.C.BadFill, u.th.C.OnFill
					}
					paint.FillShape(gtx.Ops, bg, clip.Rect{Max: size}.Op())
				}
				system.ActionInputOp(a).Add(gtx.Ops)
				pointer.CursorPointer.Add(gtx.Ops)
				s := gtx.Dp(10)
				defer op.Offset(image.Pt((size.X-s)/2, (size.Y-s)/2)).Push(gtx.Ops).Pop()
				u.windowGlyph(gtx, a, s, fg)
				return D{Size: size}
			})
		}))
	}
	return layout.Flex{}.Layout(gtx, children...)
}

// windowGlyph draws an action's glyph in a square of side s.
func (u *ui) windowGlyph(gtx C, a system.Action, s int, col color.NRGBA) {
	w := float32(gtx.Dp(1)) * 1.2
	side := float32(s)
	var p clip.Path
	p.Begin(gtx.Ops)
	box := func(x0, y0, x1, y1 float32) {
		p.MoveTo(f32.Pt(x0, y0))
		p.LineTo(f32.Pt(x1, y0))
		p.LineTo(f32.Pt(x1, y1))
		p.LineTo(f32.Pt(x0, y1))
		p.Close()
	}
	switch a {
	case system.ActionMinimize:
		p.MoveTo(f32.Pt(0, side/2))
		p.LineTo(f32.Pt(side, side/2))
	case system.ActionMaximize:
		if u.deco.Maximized {
			// Two windows, one behind the other.
			o := side / 4
			p.MoveTo(f32.Pt(o, o))
			p.LineTo(f32.Pt(o, 0))
			p.LineTo(f32.Pt(side, 0))
			p.LineTo(f32.Pt(side, side-o))
			p.LineTo(f32.Pt(side-o, side-o))
			box(0, o, side-o, side)
		} else {
			box(0, 0, side, side)
		}
	case system.ActionClose:
		p.MoveTo(f32.Pt(0, 0))
		p.LineTo(f32.Pt(side, side))
		p.MoveTo(f32.Pt(side, 0))
		p.LineTo(f32.Pt(0, side))
	}
	paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: w}.Op())
}
