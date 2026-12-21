// Package kit is the native window's components: the theme and the controls
// every page is built from, drawn in the look both windows wear. It came from
// SnmpLens, whose native window is built from the same (design/native-ui.md).
// A page asks for a button, a field or a tree,
// never draws one itself, so that the look is decided once.
package kit

import (
	"embed"
	"fmt"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/op/clip"
	"image"
	"image/color"

	"gioui.org/font"
	"gioui.org/font/opentype"
	"gioui.org/text"
	"gioui.org/widget/material"
)

// The colours are the webview's: the variables of frontend/src/style.css, one
// set per theme, by the names that file gives them. theme_test.go reads the
// file and holds these to it, so the two windows cannot drift apart.
var (
	darkTokens = map[string]uint32{
		"--bg-primary":     0x1b2636,
		"--bg-secondary":   0x1e2d42,
		"--bg-tertiary":    0x243447,
		"--bg-hover":       0x2a3f58,
		"--bg-input":       0x1a2535,
		"--border-color":   0x2a3f58,
		"--text-primary":   0xe0e6ed,
		"--text-secondary": 0x8899aa,
		"--text-muted":     0x8b9db0,
		"--accent":         0x4a9eff,
		"--accent-hover":   0x3a8eef,
		"--success":        0x44cc66,
		"--danger":         0xff4444,
		"--danger-hover":   0xcc3333,
		"--warning":        0xffcc00,
		"--inactive":       0x555555,
	}
	lightTokens = map[string]uint32{
		"--bg-primary":     0xf5f7fa,
		"--bg-secondary":   0xffffff,
		"--bg-tertiary":    0xedf0f5,
		"--bg-hover":       0xe2e7ee,
		"--bg-input":       0xffffff,
		"--border-color":   0xd1d9e6,
		"--text-primary":   0x1a2332,
		"--text-secondary": 0x4a5568,
		"--text-muted":     0x5a6675,
		"--accent":         0x2b7de9,
		"--accent-hover":   0x1a6dd8,
		"--success":        0x22a84e,
		"--danger":         0xe53e3e,
		"--danger-hover":   0xc53030,
		"--warning":        0xd69e2e,
		"--inactive":       0xaaaaaa,
	}
)

// Colours are one theme's, under the names the components use.
type Colours struct {
	Bg, Card, Cell         color.NRGBA // --bg-primary, --bg-secondary, --bg-tertiary
	Input                  color.NRGBA // --bg-input: a field
	Control, ControlHover  color.NRGBA // --bg-tertiary, --bg-hover: a secondary button
	Over                   color.NRGBA // --bg-hover: what the pointer is on
	Border, BorderHover    color.NRGBA
	Text, TextLight, Muted color.NRGBA
	Accent, AccentHover    color.NRGBA
	Fill, FillHover        color.NRGBA // a filled control, which carries OnFill
	OnFill                 color.NRGBA
	Good, Bad, Warn        color.NRGBA
	BadFill, BadFillHover  color.NRGBA // a danger button
	OnStatus               color.NRGBA // text on Good, Bad or Warn
	Inactive               color.NRGBA // --inactive: a lamp that is off
	// Backdrop is --overlay-bg, under a modal dialog.
	Backdrop color.NRGBA
	Dark     bool
}

func coloursOf(tokens map[string]uint32, dark bool) Colours {
	c := func(name string) color.NRGBA {
		v, ok := tokens[name]
		if !ok {
			panic("kit: no colour " + name)
		}
		return RGB(v)
	}
	white := RGB(0xffffff)
	onStatus := white
	if dark {
		// The dark theme's green and yellow are too light to carry white.
		onStatus = c("--bg-primary")
	}
	return Colours{
		Bg: c("--bg-primary"), Card: c("--bg-secondary"), Cell: c("--bg-tertiary"),
		Input:   c("--bg-input"),
		Control: c("--bg-tertiary"), ControlHover: c("--bg-hover"), Over: c("--bg-hover"),
		Border: c("--border-color"), BorderHover: c("--text-muted"),
		Text: c("--text-primary"), TextLight: c("--text-secondary"), Muted: c("--text-muted"),
		Accent: c("--accent"), AccentHover: c("--accent-hover"),
		Fill: c("--accent"), FillHover: c("--accent-hover"), OnFill: white,
		Good: c("--success"), Bad: c("--danger"), Warn: c("--warning"),
		BadFill: c("--danger"), BadFillHover: c("--danger-hover"),
		OnStatus: onStatus, Inactive: c("--inactive"),
		Backdrop: backdrop(dark),
		Dark:     dark,
	}
}

// backdrop is style.css's --overlay-bg, black at 0.5 over the dark theme and
// 0.3 over the light: an alpha the hexadecimal tokens above cannot carry.
func backdrop(dark bool) color.NRGBA {
	if dark {
		return Wash(RGB(0), 0.5)
	}
	return Wash(RGB(0), 0.3)
}

// Hover is what is drawn under what the pointer is on.
func (c Colours) Hover() color.NRGBA { return c.Over }

// Wash is a colour washed into a background, as the stylesheet's -subtle
// variables do: an accent row selected, an error cell.
func Wash(c color.NRGBA, f float64) color.NRGBA {
	c.A = uint8(f*255 + 0.5)
	return c
}

// State is what a mark's colour says.
type State int

const (
	StateUnknown State = iota
	StateValue
	StateGood
	StateWarn
	StateBad
	StateFailed
)

// Kind is the colour a state is drawn in.
func (c Colours) Kind(k State) color.NRGBA {
	switch k {
	case StateGood:
		return c.Good
	case StateBad, StateFailed:
		return c.Bad
	case StateWarn:
		return c.Warn
	case StateValue:
		return c.Accent
	}
	return c.Muted
}

// RGB is an opaque colour from its hexadecimal value.
func RGB(c uint32) color.NRGBA {
	return color.NRGBA{R: uint8(c >> 16), G: uint8(c >> 8), B: uint8(c), A: 0xff}
}

// Mix is a over b by the fraction f of a.
func Mix(a, b color.NRGBA, f float64) color.NRGBA {
	m := func(x, y uint8) uint8 { return uint8(float64(x)*f + float64(y)*(1-f) + 0.5) }
	return color.NRGBA{R: m(a.R, b.R), G: m(a.G, b.G), B: m(a.B, b.B), A: 0xff}
}

// The interface's faces, in the weights the window draws in (fonts/README.md).
// TrueType: Gio does not read the webview's WOFF2. Kept to what the Latin
// languages need; Japanese and Chinese fall back to the system's fonts, which
// the shaper loads, as the webview does.
//
//go:embed fonts/*.ttf
var fontFiles embed.FS

const (
	// Typeface is the interface's, as style.css names it.
	Typeface = "Nunito"
	// Mono is for timestamps, addresses and raw messages.
	Mono = "JetBrains Mono"
)

// Fonts parses the embedded faces.
func Fonts() ([]font.FontFace, error) {
	entries, err := fontFiles.ReadDir("fonts")
	if err != nil {
		return nil, err
	}
	var faces []font.FontFace
	for _, e := range entries {
		b, err := fontFiles.ReadFile("fonts/" + e.Name())
		if err != nil {
			return nil, err
		}
		ff, err := opentype.ParseCollection(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		faces = append(faces, ff...)
	}
	return faces, nil
}

// Theme is what every component draws with: the shaper and the faces, and the
// colours of the theme in use.
type Theme struct {
	Shaper *text.Shaper
	C      Colours
	// TextSize is the body's, in sp.
	TextSize float32
	// mat is Gio's material theme, for the parts of Gio drawn through it: an
	// editor's selection, a list's scrollbar.
	mat *material.Theme
	// window is the window's size, pressAt where the pointer last pressed
	// in it and pointerAt where it last was, all from Root: what an overlay
	// needs to open where there is room.
	window    image.Point
	pressAt   image.Point
	pointerAt image.Point
	root      int
}

// Root is the window's first layout, under everything else: it gives the
// theme the window's size, and registers a handler over the whole window,
// which every press reaches — Gio delivers a press to the handlers of the
// areas enclosing the one it hit — so that a select knows where it is.
// What it returns is popped once the window is laid out.
func (th *Theme) Root(gtx C) clip.Stack {
	th.window = gtx.Constraints.Max
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &th.root, Kinds: pointer.Press | pointer.Move | pointer.Enter})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok {
			th.pointerAt = e.Position.Round()
			if e.Kind == pointer.Press {
				th.pressAt = th.pointerAt
			}
		}
	}
	st := clip.Rect{Max: th.window}.Push(gtx.Ops)
	event.Op(gtx.Ops, &th.root)
	return st
}

// NewTheme is the theme in its dark colours; SetDark switches them.
func NewTheme() *Theme {
	faces, err := Fonts()
	if err != nil {
		// Built into the executable: this is a broken build, not a machine.
		panic("kit: " + err.Error())
	}
	th := &Theme{Shaper: text.NewShaper(text.WithCollection(faces)), TextSize: 13}
	th.mat = material.NewTheme()
	th.mat.Shaper = th.Shaper
	th.mat.Face = Typeface
	th.SetDark(true)
	return th
}

// SetDark takes the dark theme's colours or the light one's.
func (th *Theme) SetDark(dark bool) {
	if dark {
		th.C = coloursOf(darkTokens, true)
	} else {
		th.C = coloursOf(lightTokens, false)
	}
	th.mat.Palette = material.Palette{Bg: th.C.Bg, Fg: th.C.Text, ContrastBg: th.C.Fill, ContrastFg: th.C.OnFill}
	th.mat.TextSize = 13
}

// Material is Gio's material theme in the kit's colours and faces, for what
// is drawn through Gio's own styles.
func (th *Theme) Material() *material.Theme { return th.mat }
