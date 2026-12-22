package native

import (
	"strconv"
	"time"

	"gioui.org/layout"

	"SyslogStudio/internal/models"
)

// textFormat is a format a line of text can be declared to be in, by the name
// a reader knows it by; several are read by one engine, and some come with
// field names (lib/formats.ts).
type textFormat struct {
	id, label, hint string
	mode            models.ImportMode
	time, level     string
	message         string
}

var textFormats = []textFormat{
	{id: "auto", label: "import.format_auto", hint: "import.hint_auto", mode: models.ImportAuto},
	{id: "syslog", label: "import.format_syslog", hint: "import.hint_syslog", mode: models.ImportSyslog},
	{id: "bsd", label: "import.shape_bsd", hint: "import.hint_bsd", mode: models.ImportBSD},
	{id: "access", label: "import.format_access", hint: "import.hint_access", mode: models.ImportAccess},
	{id: "apache", label: "import.shape_apache", hint: "import.hint_apache", mode: models.ImportApache},
	{id: "json", label: "import.format_json", hint: "import.hint_json", mode: models.ImportJSON},
	{id: "clef", label: "import.format_clef", hint: "import.hint_clef", mode: models.ImportJSON, time: "@t", level: "@l", message: "@m"},
	{id: "logfmt", label: "import.format_logfmt", hint: "import.hint_logfmt", mode: models.ImportLogfmt},
	{id: "klog", label: "import.shape_klog", hint: "import.hint_klog", mode: models.ImportKlog},
	{id: "logcat", label: "import.shape_logcat", hint: "import.hint_logcat", mode: models.ImportLogcat},
	{id: "epoch", label: "import.shape_epoch", hint: "import.hint_epoch", mode: models.ImportEpoch},
	{id: "custom", label: "import.format_custom", hint: "import.hint_custom", mode: models.ImportCustom},
}

// formatOf is which of them a format is: the one whose field names it has, or
// the plain one of its engine.
func formatOf(f models.ImportFormat) textFormat {
	is := textFormats[0]
	for _, e := range textFormats {
		if e.mode != f.Mode {
			continue
		}
		if e.time == "" {
			is = e
		} else if f.JSONTime == e.time && f.JSONLevel == e.level && f.JSONMessage == e.message {
			return e
		}
	}
	return is
}

// withFormat is f read as one of them, with its field names and no other's.
func withFormat(f models.ImportFormat, id string) models.ImportFormat {
	for _, e := range textFormats {
		if e.id == id {
			f.Mode = e.mode
			f.JSONTime, f.JSONLevel, f.JSONMessage, f.JSONHost, f.JSONApp = e.time, e.level, e.message, "", ""
		}
	}
	return f
}

// formatFields declares what a line of text looks like (FormatFields.svelte):
// for a file that is imported and for a device's messages, in the same words.
// What only means something for a file is shown with ofFile.
func (u *ui) formatFields(f *form, format *models.ImportFormat, ofFile bool, picked func()) []layout.Widget {
	t := u.tr.T
	is := formatOf(*format)
	id := is.id
	var ids, names []string
	for _, e := range textFormats {
		ids, names = append(ids, e.id), append(names, t(e.label))
	}
	parts := []layout.Widget{
		u.labelled(t("import.format"), taken(pick(f, u, "format", &id, ids, names, 380), &id, func(id string) {
			*format = withFormat(*format, id)
			if picked != nil {
				picked()
			}
		})),
		u.labelled("", u.hint(t(is.hint))),
	}
	if format.Mode == models.ImportJSON || format.Mode == models.ImportLogfmt {
		// The placeholders are the names tried, not labels: what goes in the
		// box is a key of the text.
		parts = append(parts, u.labelled(t("import.fieldsHint"), sideBySide(6, 80,
			f.text(u, "json.time", &format.JSONTime, "time", coded()),
			f.text(u, "json.level", &format.JSONLevel, "level", coded()),
			f.text(u, "json.message", &format.JSONMessage, "msg", coded()),
			f.text(u, "json.host", &format.JSONHost, "host", coded()),
			f.text(u, "json.app", &format.JSONApp, "service", coded()))))
	}
	if format.Mode == models.ImportCustom {
		parts = append(parts,
			u.labelled(t("import.pattern"), f.text(u, "format.pattern", &format.Pattern, `^(?P<time>\S+) (?P<level>\w+) (?P<msg>.*)$`, coded())),
			u.labelled("", u.hint(t("import.patternHint"))))
	}
	if format.Mode == models.ImportCustom || format.Mode == models.ImportJSON || format.Mode == models.ImportLogfmt {
		parts = append(parts,
			u.labelled(t("import.timeLayout"), f.text(u, "format.layout", &format.TimeLayout, "2006-01-02T15:04:05Z07:00", coded())),
			u.labelled("", u.hint(t("import.timeLayoutHint"))))
	}
	parts = append(parts,
		u.labelled(t("import.year"), f.maybe(u, "format.year", &format.Year, strconv.Itoa(time.Now().Year()), 9999, wide(110))),
		u.labelled(t("import.timezone"), f.text(u, "format.zone", &format.Timezone, t("import.timezoneAuto"), wide(260))))
	if ofFile {
		parts = append(parts,
			f.tick(u, "format.join", &format.JoinContinuations, t("import.join")), u.hint(t("import.joinHint")),
			f.tick(u, "format.skip", &format.SkipUnmatched, t("import.skip")), u.hint(t("import.skipHint")))
	}
	return parts
}
