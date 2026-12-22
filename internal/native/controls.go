package native

import (
	"slices"
	"strconv"
	"strings"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/native/kit"
)

// form is the controls of a form, each named and bound to the value it
// changes: what is typed goes into the value, and a value changed by anything
// else is shown. A form about something else starts from a new one.
type form struct {
	fields map[string]*boundField
	picks  map[string]*kit.Select
	ticks  map[string]*widget.Bool
	tips   map[string]*kit.Tip
	press  clicks

	// off has every control read only.
	off bool
	// wrong are the fields that hold what they cannot, as of the frame being
	// laid out, and wasWrong as of the last: a button is asked about before
	// the fields under it are drawn.
	wrong, wasWrong map[string]bool
	entered         bool
	touched         bool
}

type boundField struct {
	ed   widget.Editor
	last string
}

func member[T any](m *map[string]*T, name string) *T {
	if *m == nil {
		*m = map[string]*T{}
	}
	if (*m)[name] == nil {
		(*m)[name] = new(T)
	}
	return (*m)[name]
}

// begin starts a frame, before any control of it.
func (f *form) begin() {
	f.wasWrong, f.wrong = f.wrong, map[string]bool{}
	f.entered = false
}

// reads says whether every field on screen holds something it can.
func (f *form) reads() bool { return len(f.wasWrong) == 0 }

// submitted says whether Enter was pressed in a field; changed, whether
// anything was since it was last asked.
func (f *form) submitted() bool { return f.entered }

func (f *form) changed() bool {
	was := f.touched
	f.touched = false
	return was
}

// touch redraws: what was changed may show or hide what was drawn above it.
func (f *form) touch(gtx C) {
	f.touched = true
	gtx.Execute(op.InvalidateCmd{})
}

type look = func(kit.FieldStyle) kit.FieldStyle

func wide(w unit.Dp) look { return func(s kit.FieldStyle) kit.FieldStyle { return s.Wide(w) } }
func rows(n int) look     { return func(s kit.FieldStyle) kit.FieldStyle { return s.Rows(n) } }
func wrong(bad bool) look { return func(s kit.FieldStyle) kit.FieldStyle { return s.Wrong(bad) } }
func off(is bool) look {
	return func(s kit.FieldStyle) kit.FieldStyle { return s.Off(s.Disabled || is) }
}
func coded() look { return kit.FieldStyle.Code }

// field is a line, or lines, of text; put gives the value what is typed, and
// says whether it can be.
func (f *form) field(u *ui, name, value, hint string, put func(string) bool, looks []look) layout.Widget {
	b := member(&f.fields, name)
	if b.last != value {
		b.last = value
		b.ed.SetText(value)
	}
	return func(gtx C) D {
		style := u.th.Field(&b.ed, hint).Off(f.off)
		for _, l := range looks {
			style = l(style)
		}
		b.ed.Submit = b.ed.SingleLine
		for {
			ev, ok := b.ed.Update(gtx)
			if !ok {
				break
			}
			switch ev.(type) {
			case widget.SubmitEvent:
				f.entered = true
				gtx.Execute(op.InvalidateCmd{}) // What reads it was laid out already.
			case widget.ChangeEvent:
				f.touch(gtx)
			}
		}
		if t := b.ed.Text(); put(t) {
			b.last = t
		} else {
			f.wrong[name] = true
			style = style.Wrong(true)
		}
		return style.Layout(gtx)
	}
}

func (f *form) text(u *ui, name string, v *string, hint string, looks ...look) layout.Widget {
	return f.field(u, name, *v, hint, func(s string) bool { *v = s; return true }, looks)
}

// secret is a password: dots, and never a word suggested for it.
func (f *form) secret(u *ui, name string, v *string, hint string, looks ...look) layout.Widget {
	ed := &member(&f.fields, name).ed
	ed.Mask, ed.InputHint = '•', key.HintPassword
	return f.text(u, name, v, hint, looks...)
}

// list is texts apart from each other by commas.
func (f *form) list(u *ui, name string, v *[]string, hint string, looks ...look) layout.Widget {
	b := member(&f.fields, name)
	if value := strings.Join(*v, ", "); !slices.Equal(*v, split(b.last)) {
		b.last = value
		b.ed.SetText(value)
	}
	return f.field(u, name, b.last, hint, func(s string) bool { *v = split(s); return true }, looks)
}

func split(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// figure is a whole number within bounds. The value keeps the last there was
// while the field holds no such number.
func (f *form) figure(u *ui, name string, v *int, least, most int, looks ...look) layout.Widget {
	b := member(&f.fields, name)
	value := b.last
	if n, err := strconv.Atoi(strings.TrimSpace(b.last)); err != nil || n != *v {
		value = strconv.Itoa(*v)
	}
	b.ed.Filter, b.ed.MaxLen = "0123456789", 9
	if least < 0 {
		b.ed.Filter += "-"
	}
	return f.field(u, name, value, "", func(s string) bool {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < least || n > most {
			return false
		}
		*v = n
		return true
	}, looks)
}

// maybe is a whole number, or nothing: 0.
func (f *form) maybe(u *ui, name string, v *int, hint string, most int, looks ...look) layout.Widget {
	b := member(&f.fields, name)
	b.ed.Filter, b.ed.MaxLen = "0123456789", 9
	value := b.last
	if n, _ := strconv.Atoi(b.last); n != *v {
		value = strconv.Itoa(*v)
	}
	return f.field(u, name, value, hint, func(s string) bool {
		n, err := strconv.Atoi(s)
		if s != "" && (err != nil || n > most) {
			return false
		}
		*v = n
		return true
	}, looks)
}

// typing says whether a field has the focus.
func (f *form) typing(gtx C) bool {
	for _, b := range f.fields {
		if gtx.Focused(&b.ed) {
			return true
		}
	}
	return false
}

// pick is one of several values, by the names they are shown under.
func pick[T comparable](f *form, u *ui, name string, v *T, values []T, names []string, width unit.Dp) layout.Widget {
	s := member(&f.picks, name)
	return func(gtx C) D {
		if s.Update(gtx, len(values)) {
			*v = values[s.Selected]
			f.touch(gtx)
		}
		s.Selected = max(0, slices.Index(values, *v))
		return u.th.Select(s, names...).Wide(width).Off(f.off).Layout(gtx)
	}
}

// tick is yes or no.
func (f *form) tick(u *ui, name string, v *bool, label string) layout.Widget {
	b := member(&f.ticks, name)
	return func(gtx C) D {
		if b.Update(gtx) {
			*v = b.Value
			f.touch(gtx)
		}
		b.Value = *v
		return u.th.Checkbox(b, label).Off(f.off).Layout(gtx)
	}
}

// button is a button that does something, on the goroutine that draws.
func (f *form) button(u *ui, name string, style func(*widget.Clickable) kit.ButtonStyle, do func()) layout.Widget {
	b := f.press.of(name)
	return func(gtx C) D {
		if b.Clicked(gtx) {
			do()
			gtx.Execute(op.InvalidateCmd{})
		}
		return style(b).Layout(gtx)
	}
}

// small is the button of a line or a heading.
func (f *form) small(u *ui, name string, kind kit.ButtonKind, label string, disabled bool, do func()) layout.Widget {
	return f.button(u, name, func(b *widget.Clickable) kit.ButtonStyle {
		return u.th.Button(b, kind, label).Smaller().Off(disabled)
	}, do)
}

// big is a button of a dialog's or a page's.
func (f *form) big(u *ui, name string, kind kit.ButtonKind, label string, disabled bool, do func()) layout.Widget {
	return f.button(u, name, func(b *widget.Clickable) kit.ButtonStyle {
		return u.th.Button(b, kind, label).Off(disabled)
	}, do)
}

// cross removes what it is beside.
func (f *form) cross(u *ui, name, label string, disabled bool, do func()) layout.Widget {
	return f.icon(u, name, "x", label, disabled, do)
}

// icon is a button that shows a drawing, and says what it does in a tip.
func (f *form) icon(u *ui, name, glyph, label string, disabled bool, do func()) layout.Widget {
	w := f.button(u, name, func(b *widget.Clickable) kit.ButtonStyle { return u.th.IconButton(b, glyph).Off(disabled) }, do)
	return u.tipped(member(&f.tips, name), label, w)
}

// path is a file's or a directory's, typed or chosen in the system's dialog.
func (f *form) path(u *ui, name string, v *string, hint string, choose func() (string, error), looks ...look) layout.Widget {
	browse := f.small(u, name+".browse", kit.Secondary, u.tr.T("tls.browse"), f.off, func() {
		ask(u, func() string {
			p, err := choose()
			if err != nil {
				u.tell(err.Error(), kit.StateBad)
			}
			return p
		}, func(p string) {
			if p != "" { // Cancelled otherwise.
				*v, f.touched = p, true
			}
		})
	})
	return beside(8, f.text(u, name, v, hint, looks...), browse)
}

// masked is a text a person wrote, which may name a machine, as anonymous mode
// shows it.
func (u *ui) masked(s string) string {
	if u.anonymous {
		return u.masks.Text(s)
	}
	return s
}

// beside is a control that takes the room there is, and one after it.
func beside(gap unit.Dp, w, after layout.Widget) layout.Widget {
	return func(gtx C) D {
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, w),
			layout.Rigid(layout.Spacer{Width: gap}.Layout),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X, gtx.Constraints.Min.Y = 0, 0
				return after(gtx)
			}),
		)
	}
}

// modal draws a dialog of parts that scroll, and says whether it was closed:
// by its cross, its backdrop, or Escape, which a list open in it takes first.
func (u *ui) modal(gtx C, d *kit.Dialog, title string, width unit.Dp, list *widget.List, parts []layout.Widget, actions layout.Widget) bool {
	u.shown = append(u.shown, d)
	closed := d.Dismissed(gtx) // Before the layout, which lets go of clicks nobody read.
	u.th.Dialog(d, title).Wide(width).Fitted().Layout(gtx,
		func(gtx C) D { return u.scrolled(gtx, list, 9, parts) }, actions)
	return u.escaped(gtx, d) || closed
}
