package native

import (
	"fmt"
	"image"
	"image/color"
	"strconv"

	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/io/semantic"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// logDetail is LogDetail.svelte: everything one message holds, beside the
// list, as wide as the person drags it.
type logDetail struct {
	msg   *models.SyslogMessage // nil while closed
	width unit.Dp

	list     widget.List
	texts    map[string]*widget.Selectable
	close    widget.Clickable
	prev     widget.Clickable
	next     widget.Clickable
	copyRaw  widget.Clickable
	prevTip  kit.Tip
	nextTip  kit.Tip
	sources  map[string]*models.AddressInfo // nil while being asked
	place    int                            // of msg among the rows, -1 when it is not there
	total    int
	placedAt struct {
		version int
		id      string
	}

	splitter struct {
		on    bool
		from  float32 // where it was pressed, in itself
		drawn unit.Dp // the width it was last drawn at
		last  struct {
			pressed bool
			at      int64 // milliseconds
		}
	}
}

func (d *logDetail) init(prefs map[string]string) {
	d.width = readDetailWidth(prefs)
	d.list.Axis = layout.Vertical
	d.texts = map[string]*widget.Selectable{}
	d.sources = map[string]*models.AddressInfo{}
}

// find says where the message is in the list, counting messages.
func (d *logDetail) find(p *logsPage) {
	if d.placedAt.version == p.version && d.placedAt.id == d.msg.ID {
		return
	}
	d.placedAt.version, d.placedAt.id = p.version, d.msg.ID
	d.place, d.total = -1, 0
	for _, r := range p.rows {
		if r.msg == nil {
			continue
		}
		if r.msg.ID == d.msg.ID {
			d.place = d.total
		}
		d.total++
	}
}

// step goes to the message before, or after.
func (d *logDetail) step(p *logsPage, by int) {
	n := 0
	for i, r := range p.rows {
		if r.msg == nil {
			continue
		}
		if n == d.place+by {
			p.goTo(i)
			return
		}
		n++
	}
}

func (d *logDetail) update(gtx C, p *logsPage) {
	d.drag(gtx, p)
	if d.close.Clicked(gtx) {
		d.msg = nil
	}
	if d.msg == nil {
		return
	}
	d.find(p)
	if d.prev.Clicked(gtx) && d.place > 0 {
		d.step(p, -1)
	}
	if d.next.Clicked(gtx) && d.place >= 0 && d.place < d.total-1 {
		d.step(p, 1)
	}
	d.find(p)
	if d.copyRaw.Clicked(gtx) {
		p.u.copy(gtx, p.masked(d.msg, d.msg.RawMessage))
	}
	if ip := d.msg.SourceIP; ip != "" && d.msg.Protocol != "file" {
		if _, asked := d.sources[ip]; !asked {
			d.sources[ip] = nil
			go func() {
				info := p.u.app.LookupAddress(ip)
				p.u.box.post(func() { d.sources[ip] = &info })
			}()
		}
	}
}

func (d *logDetail) drag(gtx C, p *logsPage) {
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &d.splitter, Kinds: pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		s := &d.splitter
		switch e.Kind {
		case pointer.Press:
			now := e.Time.Milliseconds()
			if s.last.pressed && now-s.last.at < 300 {
				d.width, s.on, s.last.pressed = detailAtFirst, false, false
				p.u.prefer("detail-width", d.widthText())
				continue
			}
			s.on, s.from, s.last.pressed, s.last.at = true, e.Position.X, true, now
		case pointer.Drag:
			if s.on {
				// From the width drawn, which the splitter's place is of:
				// several moves may come within a frame.
				w := s.drawn - gtx.Metric.PxToDp(int(e.Position.X-s.from))
				d.width = max(minDetail, min(maxDetail, w))
			}
		default:
			if s.on && d.width != 0 {
				p.u.prefer("detail-width", d.widthText())
			}
			s.on = false
		}
	}
}

func (d *logDetail) widthText() string { return strconv.Itoa(int(d.width + 0.5)) }

func (d *logDetail) layout(gtx C, p *logsPage) D {
	if d.msg == nil {
		return D{}
	}
	c, th, tr := p.u.th.C, p.u.th, p.u.tr
	// The list keeps room to be read, whatever the window became.
	room := gtx.Metric.PxToDp(p.u.th.Window().X) - leftBesideDetail - p.u.assist.beside(gtx)
	d.splitter.drawn = max(minDetail, min(d.width, room))
	size := image.Pt(min(gtx.Dp(d.splitter.drawn), gtx.Constraints.Max.X), gtx.Constraints.Max.Y)
	defer clip.Rect{Max: size}.Push(gtx.Ops).Pop()
	paint.FillShape(gtx.Ops, c.Card, clip.Rect{Max: size}.Op())
	gtx.Constraints = layout.Exact(size)

	place := "-"
	if d.place >= 0 {
		place = p.u.number(d.place + 1)
	}
	layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return band(gtx, c.Cell, layout.Inset{Left: 14, Right: 8, Top: 6, Bottom: 6}, func(gtx C) D {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, th.Label(13, c.Text, tr.T("log.messageDetail")).Bold().Layout),
					layout.Rigid(p.u.tipped(&d.prevTip, tr.T("log.previousMessage"), th.IconButton(&d.prev, "chevron-up").Off(d.place <= 0).Layout)),
					layout.Rigid(layout.Spacer{Width: 4}.Layout),
					layout.Rigid(th.Label(11, c.Muted, place+" / "+p.u.number(d.total)).Layout),
					layout.Rigid(layout.Spacer{Width: 4}.Layout),
					layout.Rigid(p.u.tipped(&d.nextTip, tr.T("log.nextMessage"), th.IconButton(&d.next, "chevron-down").Off(d.place < 0 || d.place >= d.total-1).Layout)),
					layout.Rigid(layout.Spacer{Width: 8}.Layout),
					layout.Rigid(th.IconButton(&d.close, "x").Layout),
				)
			})
		}),
		layout.Flexed(1, func(gtx C) D {
			fields := d.fields(p)
			body := material.List(th.Material(), &d.list)
			body.AnchorStrategy = material.Overlay
			return body.Layout(gtx, len(fields), func(gtx C, i int) D {
				return layout.Inset{Left: 14, Right: 14, Top: 5, Bottom: 5}.Layout(gtx, fields[i])
			})
		}),
	)

	paint.FillShape(gtx.Ops, c.Border, clip.Rect{Max: image.Pt(gtx.Dp(1), size.Y)}.Op())
	edge := clip.Rect{Max: image.Pt(gtx.Dp(7), size.Y)}.Push(gtx.Ops)
	event.Op(gtx.Ops, &d.splitter)
	pointer.CursorColResize.Add(gtx.Ops)
	edge.Pop()
	if d.splitter.on {
		paint.FillShape(gtx.Ops, c.Accent, clip.Rect{Max: image.Pt(gtx.Dp(2), size.Y)}.Op())
	}
	return D{Size: size}
}

func (d *logDetail) fields(p *logsPage) []layout.Widget {
	c, th, u, m := p.u.th.C, p.u.th, p.u, d.msg
	name := func(s string) layout.Widget { return th.Label(11, c.Muted, s).Layout }
	line := func(label string, value layout.Widget) layout.Widget {
		return func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Flex{Alignment: layout.Baseline}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					w := min(gtx.Dp(92), gtx.Constraints.Max.X/2)
					gtx.Constraints.Min.X, gtx.Constraints.Max.X = w, w
					return name(label)(gtx)
				}),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Flexed(1, value),
			)
		}
	}
	text := func(key, s string, mono bool, col color.NRGBA) layout.Widget {
		return func(gtx C) D { return d.selectable(gtx, p, key, s, mono, col) }
	}
	orDash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	zone := "  " + m.Timestamp.In(u.zone).Format("MST")
	version := u.tr.T("log.rfc3164")
	if m.Version == 1 {
		version = u.tr.T("log.rfc5424")
	}

	out := []layout.Widget{
		line(u.tr.T("log.severity"), func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return p.severity(gtx, m) }),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(th.Label(11, c.Muted, fmt.Sprintf("(%d)", m.Severity)).Layout),
			)
		}),
		line(u.tr.T("log.facility"), text("facility", fmt.Sprintf("%s (%d)", m.FacilityLabel, m.Facility), false, c.Text)),
		line(u.tr.T("log.timestamp"), text("timestamp", u.at(m.Timestamp)+zone, true, c.Text)),
		line(u.tr.T("log.received"), text("received", u.at(m.ReceivedAt)+zone, true, c.Text)),
		line(u.tr.T("log.sourceIP"), text("source", p.cell(m, colSource), true, c.Text)),
	}
	if info := d.sources[m.SourceIP]; info != nil && m.Protocol != "file" {
		value, col := "", c.Text
		switch {
		case info.ThisMachine:
			value = u.tr.T("log.macThisComputer")
		case !info.OnLink:
			value, col = u.tr.T("log.macRouted"), c.Muted
		case info.MAC == "":
			value, col = u.tr.T("log.macUnknown"), c.Muted
		default:
			value = info.MAC
			if u.anonymous {
				value = u.masks.MAC(value)
			}
			if info.Vendor != "" {
				value += " · " + info.Vendor
			}
			if info.Randomized {
				value += " · " + u.tr.T("log.macPrivate")
			}
		}
		out = append(out, line("MAC", text("mac", value, false, col)))
	}
	out = append(out,
		line(u.tr.T("log.protocol"), text("protocol", m.Protocol, false, c.Text)),
		line(u.tr.T("log.hostname"), text("hostname", orDash(p.cell(m, colHostname)), false, c.Text)),
		line(u.tr.T("log.appName"), text("app", orDash(m.AppName), false, c.Text)),
		line(u.tr.T("log.procID"), text("procID", orDash(m.ProcID), true, c.Text)),
		line(u.tr.T("log.msgID"), text("msgID", orDash(m.MsgID), true, c.Text)),
		line(u.tr.T("log.version"), text("version", version, false, c.Text)),
	)
	if m.ReadBy != "" {
		out = append(out, line(u.tr.T("log.readBy"), text("readBy", m.ReadBy, false, c.Text)))
	}
	block := func(label, key, s string, action layout.Widget) layout.Widget {
		return func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, name(label)),
						layout.Rigid(func(gtx C) D {
							if action == nil {
								return D{}
							}
							return action(gtx)
						}))
				}),
				layout.Rigid(layout.Spacer{Height: 4}.Layout),
				layout.Rigid(func(gtx C) D {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					rec := op.Record(gtx.Ops)
					dims := layout.UniformInset(8).Layout(gtx, text(key, s, true, c.Text))
					call := rec.Stop()
					r := image.Rectangle{Max: dims.Size}
					kit.Fill(gtx, c.Bg, r, gtx.Dp(4))
					kit.Outline(gtx, c.Border, r, gtx.Dp(4), gtx.Dp(1))
					call.Add(gtx.Ops)
					return dims
				}),
			)
		}
	}
	if m.StructuredData != "" {
		out = append(out, block(u.tr.T("log.structuredData"), "structured", p.masked(m, m.StructuredData), nil))
	}
	return append(out,
		block(u.tr.T("log.message"), "message", p.masked(m, m.Message), nil),
		block(u.tr.T("log.rawMessage"), "raw", p.masked(m, m.RawMessage),
			th.Button(&d.copyRaw, kit.Tertiary, u.tr.T("log.copy")).Smaller().Layout),
	)
}

// selectable is a value that can be selected and copied, as a page's text can.
func (d *logDetail) selectable(gtx C, p *logsPage, key, s string, mono bool, col color.NRGBA) D {
	t := d.texts[key]
	if t == nil {
		t = new(widget.Selectable)
		d.texts[key] = t
	}
	if t.Text() != s {
		t.SetText(s)
		t.ClearSelection()
	}
	paintWith := func(col color.NRGBA) op.CallOp {
		m := op.Record(gtx.Ops)
		paint.ColorOp{Color: col}.Add(gtx.Ops)
		return m.Stop()
	}
	face, size := font.Font{Typeface: kit.Typeface}, unit.Sp(12)
	if mono {
		face.Typeface, size = kit.Mono, 11
	}
	rec := op.Record(gtx.Ops)
	dims := t.Layout(gtx, p.u.th.Shaper, face, size, paintWith(col), paintWith(kit.Wash(p.u.th.C.Accent, 0.3)))
	call := rec.Stop()
	// A selectable text says nothing of itself, unlike a label.
	defer clip.Rect{Max: dims.Size}.Push(gtx.Ops).Pop()
	semantic.LabelOp(s).Add(gtx.Ops)
	call.Add(gtx.Ops)
	return dims
}
