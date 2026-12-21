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

const titleBarHeight = 32 // dp

// titleBar is the window's own, drawn where the platform draws none (loop
// says when): the name, a stretch that moves the window, and its buttons. A
// webview's window never needed one; GTK decorates it.
func (u *ui) titleBar(gtx C) D {
	if u.deco == nil {
		return D{}
	}
	c := u.th.C
	size := image.Pt(gtx.Constraints.Max.X, gtx.Dp(titleBarHeight))
	paint.FillShape(gtx.Ops, c.Cell, clip.Rect{Max: size}.Op())
	paint.FillShape(gtx.Ops, c.Border, clip.Rect{Min: image.Pt(0, size.Y-gtx.Dp(1)), Max: size}.Op())
	gtx.Constraints = layout.Exact(size)
	return layout.Flex{}.Layout(gtx,
		layout.Flexed(1, func(gtx C) D {
			return u.deco.LayoutMove(gtx, func(gtx C) D {
				return layout.W.Layout(gtx, func(gtx C) D {
					// A label draws at the top of the height it is given.
					gtx.Constraints.Min = image.Point{}
					return layout.Inset{Left: 14}.Layout(gtx, u.th.Label(12, c.TextLight, title).Bold().Layout)
				})
			})
		}),
		layout.Rigid(u.windowButtons),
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
