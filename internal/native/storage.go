package native

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"gioui.org/layout"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
)

// storagePane is the history's settings: whether it is kept, for how long, how
// its space goes back to the disk, and where that leaves the database
// (RetentionSettings.svelte).
type storagePane struct {
	f      form
	loaded bool
	cfg    models.StorageConfig
	// kept is "custom" for a number of days written by hand, or the number.
	kept  string
	dirty bool
	busy  bool

	encryption encryptionPane
}

var retentionPresets = []int{1, 7, 30, 90, 180, 365}

func (p *storagePane) enter(u *ui) {
	p.loaded, p.encryption.loaded = false, false
	read(u, u.app.GetStorageConfig, func(cfg models.StorageConfig) {
		p.cfg, p.loaded, p.dirty = cfg, true, false
		p.cfg.Cleanup.At = cmp.Or(p.cfg.Cleanup.At, "03:00")
		p.cfg.Cleanup.MonthDay = max(1, p.cfg.Cleanup.MonthDay)
		p.kept = strconv.Itoa(cfg.RetentionDays)
		if cfg.RetentionDays > 0 && !slices.Contains(retentionPresets, cfg.RetentionDays) {
			p.kept = "custom"
		}
	})
	p.encryption.enter(u)
	go u.refreshStorage()
}

// keep saves what was changed. Not while a field is typed in: 1 on the way to
// 180 days is a retention that would delete almost everything.
func (p *storagePane) keep(u *ui, now bool) {
	if !p.dirty || !now || !p.f.reads() {
		return
	}
	p.dirty = false
	out := p.cfg
	out.Path = "" // Where the database is, is not this form's to say.
	u.saves.add(func() {
		u.app.SetStorageConfig(out)
		go u.refreshStorage() // The forecast follows.
	})
}

func (p *storagePane) parts(gtx C, u *ui) []layout.Widget {
	if !p.loaded {
		return nil
	}
	f, t, cfg := &p.f, u.tr.T, &p.cfg
	p.dirty = f.changed() || p.dirty
	p.keep(u, !f.typing(gtx) || f.submitted())
	f.begin()

	parts := []layout.Widget{
		f.tick(u, "enabled", &cfg.Enabled, t("settings.enablePersistence")),
		u.labelled(t("settings.databasePath"), u.th.Code(12, u.th.C.TextLight, cfg.Path).Wrapped(3).Layout),
	}
	parts = append(parts, p.retention(u)...)
	parts = append(parts, p.forecast(u), p.information(u))
	parts = append(parts, line(8,
		f.small(u, "compact", kit.Secondary, t("settings.compactDatabase"), p.busy, func() {
			p.work(u, u.app.CompactDatabase, "settings.compactSuccess")
		}),
		f.small(u, "clear", kit.Danger, t("settings.clearAllLogs"), p.busy, func() {
			u.question.ask(t("settings.clearAllLogs"), t("settings.clearConfirm"), t("settings.clearAllLogs"), func() {
				p.work(u, u.app.ClearDatabase, "settings.clearSuccess")
			})
		})))
	return append(parts, p.encryption.parts(u)...)
}

func (p *storagePane) work(u *ui, do func() error, done string) {
	p.busy = true
	u.do(do, func(err error) {
		p.busy = false
		if err != nil {
			u.say(err.Error(), kit.StateBad)
			return
		}
		u.say(u.tr.T(done), kit.StateGood)
		u.historyChanged()
	})
}

// historyChanged shows the history again: its messages are no longer those.
func (u *ui) historyChanged() {
	if u.logs.historyShown() {
		u.logs.query(1)
	}
	go u.refreshStorage()
}

// bytesPerMessage is what a message takes on average, as measured on real data.
const bytesPerMessage = 560

func (p *storagePane) retention(u *ui) []layout.Widget {
	f, t, cfg := &p.f, u.tr.T, &p.cfg
	var kept, keptNames []string
	for _, d := range retentionPresets {
		kept, keptNames = append(kept, strconv.Itoa(d)), append(keptNames, strconv.Itoa(d)+" "+t("settings.days"))
	}
	kept = append(kept, "0", "custom")
	keptNames = append(keptNames, t("settings.unlimited"), t("storage.custom"))
	days := taken(pick(f, u, "kept", &p.kept, kept, keptNames, 200), &p.kept, func(k string) {
		if n, err := strconv.Atoi(k); err == nil {
			cfg.RetentionDays = n
		} else if cfg.RetentionDays == 0 {
			cfg.RetentionDays = 30
		}
	})
	if p.kept == "custom" {
		days = line(8, days, fixed(90, f.figure(u, "days", &cfg.RetentionDays, 1, 36500)), u.th.Label(12, u.th.C.Muted, t("settings.days")).Layout)
	}

	limit := func(values []int, name func(int) string) []string {
		var names []string
		for _, v := range values {
			if v == 0 {
				names = append(names, t("settings.unlimited"))
			} else {
				names = append(names, name(v))
			}
		}
		return names
	}
	counts, sizes := []int{10_000, 100_000, 1_000_000, 10_000_000, 0}, []int{100, 500, 1024, 5120, 0}
	// A limit set by hand in the file is one of the choices too.
	counts, sizes = withValue(counts, cfg.MaxMessages), withValue(sizes, cfg.MaxSizeMB)

	parts := []layout.Widget{
		u.labelled(t("settings.retentionDays"), days),
		u.labelled(t("settings.maxMessages"), pick(f, u, "count", &cfg.MaxMessages, counts, limit(counts, u.number), 200)),
		orNil(cfg.MaxMessages > 0, u.labelled("", u.hint("≈ "+roundSize(float64(cfg.MaxMessages)*bytesPerMessage/(1<<20))))),
		u.labelled(t("settings.maxSize"), pick(f, u, "size", &cfg.MaxSizeMB, sizes, limit(sizes, func(mb int) string {
			if mb < 1024 {
				return strconv.Itoa(mb) + " MB"
			}
			return strconv.FormatFloat(float64(mb)/1024, 'f', -1, 64) + " GB"
		}), 200)),
		orNil(cfg.MaxSizeMB > 0, u.labelled("", u.hint("≈ "+roughCount(cfg.MaxSizeMB*(1<<20)/bytesPerMessage)+" "+t("settings.messagesApprox")))),
	}
	every := cfg.Cleanup.Every
	if cfg.RetentionDays > 0 {
		parts = append(parts,
			u.labelled(t("storage.align"), pick(f, u, "align", &cfg.RetentionAlign,
				[]string{models.AlignNone, models.AlignDay, models.AlignWeek, models.AlignMonth},
				[]string{t("storage.alignNone"), t("storage.alignDay"), t("storage.alignWeek"), t("storage.alignMonth")}, 260)),
			orNil(cfg.RetentionAlign != "", u.labelled("", u.hint(t("storage.alignHint")))),
			u.labelled(t("storage.cleanup"), taken(pick(f, u, "every", &cfg.Cleanup.Every,
				[]string{models.CleanupContinuous, models.CleanupDaily, models.CleanupWeekly, models.CleanupMonthly},
				[]string{t("storage.continuous"), t("storage.daily"), t("storage.weekly"), t("storage.monthly")}, 260),
				&cfg.Cleanup.Every, func(every string) {
					// Compacting after a scheduled cleanup means nothing without one.
					if every == "" && cfg.Compaction == models.CompactAfterCleanup {
						cfg.Compaction = models.CompactAuto
					}
				})),
			orNil(every != "", u.labelled("", u.schedule(f, &cfg.Cleanup))),
			u.labelled("", u.hint(t(map[bool]string{true: "storage.continuousHint", false: "storage.scheduleHint"}[every == ""]))),
		)
	}
	ways, wayNames := []string{models.CompactAuto, models.CompactManual}, []string{t("storage.compactAuto"), t("storage.compactManual")}
	if every != "" {
		ways, wayNames = slices.Insert(ways, 1, models.CompactAfterCleanup), slices.Insert(wayNames, 1, t("storage.compactAfter"))
	}
	hint := map[string]string{models.CompactManual: "storage.compactManualHint", models.CompactAfterCleanup: "storage.compactAfterHint"}[cfg.Compaction]
	return append(parts,
		u.labelled(t("storage.compaction"), pick(f, u, "compaction", &cfg.Compaction, ways, wayNames, 340)),
		u.labelled("", u.hint(t(cmp.Or(hint, "storage.compactAutoHint")))))
}

func withValue(values []int, v int) []int {
	if !slices.Contains(values, v) {
		return append([]int{v}, values...)
	}
	return values
}

// schedule is the day and the hour of what is done every so often: a cleanup,
// a backup.
func (u *ui) schedule(f *form, c *models.CleanupSchedule) layout.Widget {
	t := u.tr.T
	word := func(key string) layout.Widget { return u.th.Label(12, u.th.C.Muted, t(key)).Layout }
	var ws []layout.Widget
	switch c.Every {
	case models.CleanupWeekly:
		ws = append(ws, pick(f, u, "weekday", &c.Weekday, []int{0, 1, 2, 3, 4, 5, 6}, i18n.Weekdays(u.tr.Locale()), 160))
	case models.CleanupMonthly:
		ws = append(ws, word("storage.onDay"), fixed(60, f.figure(u, "monthday", &c.MonthDay, 1, 31)))
	}
	at := f.field(u, "at", c.At, "03:00", func(s string) bool {
		clock, err := time.Parse("15:04", strings.TrimSpace(s))
		if err != nil {
			return false
		}
		if clock.Format("15:04") == s {
			c.At = s
		}
		return clock.Format("15:04") == s
	}, nil)
	return line(8, append(ws, word("storage.at"), fixed(80, at))...)
}

func (p *storagePane) forecast(u *ui) layout.Widget {
	t, st := u.tr.T, &u.s.storage
	say := func(s string) layout.Widget { return u.th.Label(12, u.th.C.TextLight, s).Wrapped(5).Layout }
	days := func(n float64) string {
		if n < 1 {
			return "< 1"
		}
		return u.number(int(math.Round(n)))
	}
	parts := []layout.Widget{u.heading(t("storage.forecast")), orNil(st.Compacting, say(t("storage.compacting")))}
	if fc := st.Forecast; fc.MessagesPerDay <= 0 {
		parts = append(parts, say(t("storage.noData")))
	} else {
		parts = append(parts, say(t("storage.rate", "messages", u.number(int(math.Round(fc.MessagesPerDay))), "size", roundSize(fc.GrowthMBPerDay))))
		steady := ""
		switch fc.BoundBy {
		case "age":
			steady = t("storage.steadyAge", "days", u.number(p.cfg.RetentionDays), "size", roundSize(fc.SteadyMB))
		case "count":
			steady = t("storage.steadyCount", "count", u.number(p.cfg.MaxMessages), "size", roundSize(fc.SteadyMB))
		case "size":
			steady = t("storage.steadySize", "size", roundSize(fc.SteadyMB))
		}
		if steady == "" {
			parts = append(parts, say(t("storage.unbounded", "size", roundSize(fc.GrowthMBPerDay))))
		} else {
			reached := t("storage.reached")
			if fc.SteadyInDays > 0 {
				reached = t("storage.reachedIn", "days", days(fc.SteadyInDays))
			}
			parts = append(parts, say(steady+" — "+reached),
				orNil(p.cfg.Compaction == models.CompactManual && fc.FileMB > fc.SteadyMB*1.05, say(t("storage.fileStays", "size", roundSize(fc.FileMB)))))
		}
		switch {
		case fc.DiskFreeMB <= 0:
		case fc.DiskFullInDays > 0:
			parts = append(parts, u.note(kit.StateWarn, t("storage.diskFull", "free", roundSize(fc.DiskFreeMB), "days", days(fc.DiskFullInDays))))
		default:
			parts = append(parts, say(t("storage.diskOk", "free", roundSize(fc.DiskFreeMB))))
		}
	}
	parts = append(parts, u.hint(t("storage.usedOfFile", "used", roundSize(st.UsedMB), "file", roundSize(st.DatabaseSizeMB))))
	if c := st.LastCleanup; c != nil {
		parts = append(parts, u.hint(t("storage.lastCleanup", "when", u.when(c.At), "deleted", u.number(int(c.Deleted)), "freed", roundSize(c.FreedMB))))
	}
	switch {
	case p.cfg.RetentionDays == 0:
	case p.cfg.Cleanup.Every == "":
		parts = append(parts, u.hint(t("storage.nextContinuous")))
	case st.NextCleanup != "":
		parts = append(parts, u.hint(t("storage.nextCleanup", "when", u.when(st.NextCleanup))))
	}
	return u.card(column(6, parts...))
}

func (p *storagePane) information(u *ui) layout.Widget {
	t, st := u.tr.T, &u.s.storage
	row := func(key, value string) layout.Widget {
		return u.labelled(t(key), u.th.Code(12, u.th.C.Text, value).Layout)
	}
	return column(6,
		u.heading(t("settings.databaseInfo")),
		row("settings.messagesStored", u.number(int(st.MessageCount))),
		row("settings.databaseSize", sizeText(st.DatabaseSizeMB)),
		row("settings.oldestMessage", cmp.Or(u.when(st.OldestTimestamp), "—")),
		orNil(st.DroppedWrites > 0, u.labelled(t("settings.droppedWrites"), u.th.Code(12, u.th.C.Bad, u.number(int(st.DroppedWrites))).Layout)))
}

// when is an instant the application wrote, as every list shows one.
func (u *ui) when(iso string) string {
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return iso
	}
	return u.at(t)
}

// roundSize is a size as a forecast says it: no more precise than it is.
func roundSize(mb float64) string {
	f := func(v float64, digits int) string { return strconv.FormatFloat(v, 'f', digits, 64) }
	switch {
	case !(mb > 0) || math.IsInf(mb, 0):
		return "0 MB"
	case mb < 1:
		return f(max(1, math.Round(mb*1024)), 0) + " KB"
	case mb < 10:
		return f(mb, 1) + " MB"
	case mb < 1024:
		return f(mb, 0) + " MB"
	case mb < 1<<20:
		return f(mb/1024, 1) + " GB"
	}
	return f(mb/(1<<20), 1) + " TB"
}

func roughCount(n int) string {
	switch {
	case n >= 1_000_000:
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	case n >= 1000:
		return strconv.Itoa((n+500)/1000) + "K"
	}
	return strconv.Itoa(n)
}
