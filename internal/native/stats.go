package native

import (
	"fmt"
	"image"

	"gioui.org/layout"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
)

// statsPage is Dashboard.svelte: what the application counts, as it says it.
type statsPage struct {
	list widget.List
}

func (p *statsPage) layout(gtx C, u *ui) D {
	st, c := u.s.stats, u.th.C
	used := 0.0
	if st.BufferMax > 0 {
		used = float64(st.BufferUsed) / float64(st.BufferMax)
	}
	fill := c.Accent
	switch {
	case used > 0.9:
		fill = c.Bad
	case used > 0.7:
		fill = c.Warn
	}
	centred := func(w layout.Widget) layout.Widget {
		return func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Center.Layout(gtx, w)
		}
	}
	tile := func(value, name string, rate bool, more ...layout.Widget) layout.Widget {
		col := c.Text
		if rate {
			col = c.Accent
		}
		parts := []layout.Widget{
			centred(u.th.Label(28, col, value).Bold().Layout),
			centred(u.th.Label(12, c.Muted, name).Layout),
		}
		return func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return u.th.Card(gtx, 16, func(gtx C) D {
				d := column(4, append(parts, more...)...)(gtx)
				d.Size.Y = max(d.Size.Y, gtx.Dp(90)) // The three as tall as the one with a bar.
				return d
			})
		}
	}
	return u.scrolled(gtx, &p.list, 16, []layout.Widget{
		sideBySide(16, 180,
			tile(i18n.FormatNumber(u.tr.Locale(), float64(st.TotalMessages)), u.tr.T("dashboard.totalMessages"), false),
			tile(fmt.Sprintf("%.1f", st.MessagesPerSec), u.tr.T("dashboard.messagesPerSec"), true),
			tile(u.number(st.BufferUsed), u.tr.T("dashboard.bufferUsed"), false,
				u.bar(used, 6, fill),
				centred(u.th.Label(10, c.Muted, u.tr.T("dashboard.bufferPercent",
					"percent", int(used*100+0.5), "max", u.number(st.BufferMax))).Layout)),
		),
		sideBySide(16, 300, p.severities(u), p.sources(u)),
	})
}

func (p *statsPage) severities(u *ui) layout.Widget {
	c, counts := u.th.C, u.s.stats.MessagesByLevel
	var most int64 = 1
	for _, n := range counts {
		most = max(most, n)
	}
	parts := []layout.Widget{u.heading(u.tr.T("dashboard.messagesBySeverity"))}
	for s := range models.Severity(8) {
		name := models.SeverityToLabel(s)
		n := counts[name]
		if n == 0 {
			continue
		}
		parts = append(parts, func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(fixed(80, u.th.Label(12, c.TextLight, name).Aligned(text.End).Layout)),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Flexed(1, u.bar(float64(n)/float64(most), 16, severityColour(s))),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Rigid(fixed(70, u.th.Code(12, c.TextLight, i18n.FormatNumber(u.tr.Locale(), float64(n))).Aligned(text.End).Layout)),
			)
		})
	}
	if len(parts) == 1 {
		parts = append(parts, u.empty(u.tr.T("dashboard.noData")))
	}
	return u.card(column(8, parts...))
}

func (p *statsPage) sources(u *ui) layout.Widget {
	c := u.th.C
	parts := []layout.Widget{u.heading(u.tr.T("dashboard.topSources"))}
	for i, s := range u.s.stats.TopSources {
		host := s.Hostname
		if u.anonymous {
			host = u.masks.Host(host)
		}
		parts = append(parts, ends(
			line(8, fixed(26, u.th.Label(11, c.Muted, fmt.Sprint("#", i+1)).Layout), u.th.Code(12, c.Text, host).Layout),
			u.th.Code(12, c.TextLight, i18n.FormatNumber(u.tr.Locale(), float64(s.Count))).Layout))
	}
	if len(parts) == 1 {
		parts = append(parts, u.empty(u.tr.T("dashboard.noData")))
	}
	return u.card(column(8, parts...))
}

// fixed is w in a column of a width of its own.
func fixed(width unit.Dp, w layout.Widget) layout.Widget {
	return func(gtx C) D {
		px := min(gtx.Dp(width), gtx.Constraints.Max.X)
		gtx.Constraints = layout.Constraints{Min: image.Pt(px, 0), Max: image.Pt(px, gtx.Constraints.Max.Y)}
		d := w(gtx)
		d.Size.X = px
		return d
	}
}
