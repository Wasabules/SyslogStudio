package native

import (
	"cmp"
	"image"
	"slices"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/widget"

	"SyslogStudio/internal/importer"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// importDialog imports a log file (ImportDialog.svelte). Most of what is read
// out of a plain file is inferred, so it is sampled first and what was
// recognised is shown: a guess that can be seen can be refused.
type importDialog struct {
	dlg  kit.Dialog
	list widget.List
	f    form

	path    string
	preview *importer.Preview
	format  models.ImportFormat
	// adopted says the format was the detector's to name, not a person's.
	adopted  bool
	formats  bool // the panel that says how to read the file is open
	persist  bool
	busy     bool
	problem  string
	asked    int       // the previews asked for: the last alone counts
	due      time.Time // when what was typed is tried
	own      []models.SourceTemplate
	template string
	naming   templateNaming
}

func (u *ui) openImport() {
	d := &importDialog{format: models.ImportFormat{Mode: models.ImportAuto, JoinContinuations: true}}
	u.importing = d
	ask(u, u.app.GetSourceTemplates, func(ts []models.SourceTemplate) {
		for _, t := range ts {
			if m := t.Rule.Format.Mode; t.Name != "" && m != "" && m != models.ImportAuto { // Unnamed, it is one of ours.
				d.own = append(d.own, t)
			}
		}
	})
}

// choose asks for the file, and reads its sample.
func (d *importDialog) choose(u *ui) {
	d.busy = true
	go func() {
		path, err := u.app.SelectLogFile()
		if err != nil || path == "" {
			u.box.post(func() {
				d.busy = false
				if err != nil {
					u.say(err.Error(), kit.StateBad)
				}
			})
			return
		}
		// Whatever the last import used, because the next file is usually the
		// same kind of file.
		format := u.app.GetImportFormat()
		format.Mode = cmp.Or(format.Mode, models.ImportAuto)
		p, err := u.app.PreviewLogFile(path, format)
		problem, adopted := "", false
		if err == nil && format.Mode == models.ImportAuto && p.Result.DetectedMode != "" {
			// Read again as what it was found to be, so that what is shown is
			// what that way of reading gives.
			format.Mode, adopted = p.Result.DetectedMode, true
			if again, err := u.app.PreviewLogFile(path, format); err != nil {
				problem = err.Error()
			} else {
				p = again
			}
		}
		u.box.post(func() {
			d.busy = false
			if err != nil {
				u.say(err.Error(), kit.StateBad)
				return
			}
			d.path, d.preview, d.format, d.adopted, d.problem = path, &p, format, adopted, problem
		})
	}()
}

// importAfter is how long what is typed rests before the sample is read again:
// a pattern is wrong for most of the time it takes to write one.
const importAfter = 250 * time.Millisecond

// read reads the sample again as the format now has it. A format that is
// refused leaves the last sample on screen, and says why.
func (d *importDialog) read(u *ui) {
	d.asked++
	mine, path, format := d.asked, d.path, d.format
	var p importer.Preview
	u.do(func() (err error) { p, err = u.app.PreviewLogFile(path, format); return err }, func(err error) {
		if mine != d.asked {
			return
		}
		if d.problem = ""; err != nil {
			d.problem = err.Error()
			return
		}
		d.preview = &p
	})
}

func (d *importDialog) run(u *ui) {
	d.busy = true
	path, persist, format := d.path, d.persist, d.format
	var r importer.Result
	u.do(func() (err error) { r, err = u.app.ImportLogFile(path, persist, format); return err }, func(err error) {
		d.busy = false
		if err != nil {
			u.say(err.Error(), kit.StateBad)
			return
		}
		// Importing is a request to see a file: held, the list would only
		// count its messages.
		u.logs.setFrozen(false)
		u.say(u.tr.T("import.done", "count", r.Imported, "file", r.File), kit.StateGood)
		u.importing = nil
		if persist {
			u.historyChanged()
		}
	})
}

// shapeLabels name what the detector can report, beside the names of the ways
// to read a file.
var shapeLabels = map[string]string{
	"syslog": "import.format_syslog", "json": "import.format_json", "access": "import.format_access", "logfmt": "import.format_logfmt",
	"bsd": "import.shape_bsd", "klog": "import.shape_klog", "logcat": "import.shape_logcat", "apache": "import.shape_apache",
	"epoch": "import.shape_epoch", "plain": "import.shape_plain", "mixed": "import.shape_mixed",
}

func (d *importDialog) layout(gtx C, u *ui) bool {
	f, t := &d.f, u.tr.T
	if d.preview != nil && f.changed() {
		d.due = gtx.Now.Add(importAfter)
	}
	if !d.due.IsZero() {
		if gtx.Now.Before(d.due) {
			gtx.Execute(op.InvalidateCmd{At: d.due})
		} else {
			d.due = time.Time{}
			d.read(u)
		}
	}
	f.off = d.busy
	f.begin()
	closed := false
	actions := []layout.Widget{f.big(u, "cancel", kit.Ghost, t("import.cancel"), d.busy, func() { closed = true })}
	var parts []layout.Widget
	if d.preview == nil {
		parts = []layout.Widget{u.para(t("import.intro")), f.big(u, "choose", kit.Primary, t("import.choose"), d.busy, func() { d.choose(u) })}
	} else {
		parts = d.sample(u)
		actions = append(actions, f.big(u, "import", kit.Primary, t("import.confirm"), d.busy || !f.reads(), func() { d.run(u) }))
	}
	return u.modal(gtx, &d.dlg, t("import.title"), 760, &d.list, parts, atRight(line(8, actions...))) && !d.busy || closed
}

func (d *importDialog) sample(u *ui) []layout.Widget {
	f, t, c, r := &d.f, u.tr.T, u.th.C, d.preview.Result
	plain := r.Imported - r.Syslog
	count := func(n int, key string, shown bool) layout.Widget {
		return orNil(shown, column(2, u.th.Label(16, c.Text, u.number(n)).Bold().Layout, u.th.Label(11, c.Muted, t(key)).Layout))
	}
	counts := []layout.Widget{count(r.Imported, "import.linesSampled", true), count(r.Syslog, "import.syslogLines", true), count(plain, "import.plainLines", true),
		count(r.HostDetected, "import.hostDetected", r.HostDetected > 0), count(r.Unmatched, "import.unmatched", r.Unmatched > 0), count(r.Joined, "import.joined", r.Joined > 0)}
	parts := []layout.Widget{
		u.th.Code(12, c.TextLight, r.File).Wrapped(2).Layout,
		sideBySide(8, 90, slices.DeleteFunc(counts, func(w layout.Widget) bool { return w == nil })...),
	}
	if r.Detected != "" {
		said := t("import.detected") + " " + t(cmp.Or(shapeLabels[r.Detected], "import.shape_plain"))
		if d.adopted {
			said += " " + t("import.adopted")
		}
		parts = append(parts, u.th.Label(12, c.Text, said).Wrapped(2).Layout)
	}
	if plain > 0 && d.format.Mode == models.ImportAuto {
		parts = append(parts, u.hint(t("import.inferred", "time", r.TimeDetected, "level", r.LevelDetected, "total", plain)))
	}
	var severities []layout.Widget
	for level := models.SevEmergency; level <= models.SevDebug; level++ {
		label := models.SeverityToLabel(level)
		if n := r.BySeverity[label]; n > 0 {
			severities = append(severities, u.chip(label+" "+u.number(n), severityColour(level)))
		}
	}
	rows := make([]layout.Widget, 0, 8)
	for _, m := range d.preview.Messages[:min(8, len(d.preview.Messages))] {
		rows = append(rows, func(gtx C) D {
			gtx.Constraints.Min = image.Point{}
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(fixed(80, u.th.Label(11, severityColour(m.Severity), m.SeverityLabel).Bold().Layout)),
				layout.Flexed(1, u.th.Code(11, c.Text, u.masked(oneLine(m.Message))).Layout))
		})
	}
	is := formatOf(d.format)
	arrow := either(d.formats, "chevron-down", "chevron-right")
	parts = append(parts, orNil(len(severities) > 0, line(6, severities...)), u.card(column(4, rows...)),
		f.button(u, "formats", func(b *widget.Clickable) kit.ButtonStyle {
			return u.th.Button(b, kit.Ghost, t("import.advanced")+" — "+t(is.label)).WithIcon(arrow).Smaller()
		}, func() { d.formats = !d.formats }))
	if d.formats {
		byHand := func() { d.adopted = false }
		if len(d.own) > 0 {
			ids, names := []string{""}, []string{t("sources.tplChoose")}
			for _, o := range d.own {
				ids, names = append(ids, o.ID), append(names, o.Name)
			}
			parts = append(parts, u.labelled(t("sources.fromTemplate"), taken(pick(f, u, "template", &d.template, ids, names, 300), &d.template, func(id string) {
				for _, o := range d.own {
					if o.ID == id {
						join, skip := d.format.JoinContinuations, d.format.SkipUnmatched
						d.format = o.Rule.Format
						d.format.JoinContinuations, d.format.SkipUnmatched = join, skip
						byHand()
					}
				}
			})))
		}
		parts = append(parts, u.formatFields(f, &d.format, true, byHand)...)
		parts = append(parts, orNil(d.problem != "", u.note(kit.StateBad, d.problem)))
		if d.format.Mode != models.ImportAuto {
			parts = append(parts, d.naming.layout(u, func() models.SourceRule {
				r := emptyRule()
				r.Format = d.format
				r.Format.JoinContinuations, r.Format.SkipUnmatched = false, false
				return r
			}))
		}
	}
	return append(parts, f.tick(u, "persist", &d.persist, t("import.persist")),
		u.hint(t("import.persistHint")), u.hint(t("import.noAlertsHint")))
}
