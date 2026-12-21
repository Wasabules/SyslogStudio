// Package icon draws the interface's icons in the native window: the very
// icons the webview draws, read from the same SVG, so that a button moving from
// one window to the other keeps its glyph.
package icon

import (
	"image"
	"image/color"
	"math"
	"sync"
	"time"

	"gioui.org/f32"
	"gioui.org/layout"
	gioop "gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
)

var (
	mu     sync.Mutex
	parsed = map[string][]figure{}
)

// figures is the icon's outline, read once.
func figures(name string) []figure {
	mu.Lock()
	defer mu.Unlock()
	if f, ok := parsed[name]; ok {
		return f
	}
	src, ok := sources[name]
	if !ok {
		parsed[name] = nil
		return nil
	}
	f, err := parseSVG(src)
	if err != nil {
		// Every icon is read by a test: this is one written wrong.
		f = nil
	}
	parsed[name] = f
	return f
}

// Has says whether there is an icon of that name.
func Has(name string) bool {
	_, ok := sources[name]
	return ok
}

// stroke is the webview's stroke-width, in the 24-unit square the icons are
// drawn on.
const stroke = 2

// Spinner is the icon that turns wherever it is drawn: what says something is under way. Drawn still, it reads
// as a mark that stays, and a button working looks like one that has stopped.
const Spinner = "loader-circle"

// spinTurn is one turn, at a steady speed.
const spinTurn = 800 * time.Millisecond

// spinAngle is where the spinner is at t, in radians.
func spinAngle(t time.Time) float32 {
	return float32(t.UnixNano()%int64(spinTurn)) / float32(spinTurn) * 2 * math.Pi
}

// Layout draws the icon in a square of side size, in col, and takes that
// square. An unknown name takes the square and draws nothing, as the webview's
// Icon does. The Spinner turns, and asks for the frame after while it is
// drawn: a window shows one only while something is under way.
func Layout(gtx layout.Context, name string, size unit.Dp, col color.NRGBA) layout.Dimensions {
	side := gtx.Dp(size)
	scale := float32(side) / 24
	if name == Spinner {
		mid := float32(side) / 2
		defer gioop.Affine(f32.Affine2D{}.Rotate(f32.Pt(mid, mid), spinAngle(gtx.Now))).Push(gtx.Ops).Pop()
		gtx.Execute(gioop.InvalidateCmd{})
	}
	for _, f := range figures(name) {
		var p clip.Path
		p.Begin(gtx.Ops)
		at := func(q pt) f32.Point { return f32.Pt(float32(q.x)*scale, float32(q.y)*scale) }
		for _, o := range f.ops {
			switch o.kind {
			case opMove:
				p.MoveTo(at(o.to))
			case opLine:
				p.LineTo(at(o.to))
			case opCubic:
				p.CubeTo(at(o.c1), at(o.c2), at(o.to))
			case opClose:
				p.Close()
			}
		}
		spec := p.End()
		if f.filled {
			paint.FillShape(gtx.Ops, col, clip.Outline{Path: spec}.Op())
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: spec, Width: stroke * scale}.Op())
	}
	return layout.Dimensions{Size: image.Pt(side, side)}
}
