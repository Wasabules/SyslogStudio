package native

import (
	"image/color"
	"math"
	"time"

	"gioui.org/layout"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
)

// banner is a line across the page that stays while what it says is so: a
// drawing, words, more words in a lighter colour, and what can be done.
func (u *ui) banner(gtx C, glyph string, col color.NRGBA, title, more string, actions ...layout.Widget) D {
	c := u.th.C
	return band(gtx, kit.Wash(col, 0.15), layout.Inset{Left: 12, Right: 12, Top: 6, Bottom: 6}, func(gtx C) D {
		return ends(func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return icon.Layout(gtx, glyph, 14, col) }),
				layout.Rigid(layout.Spacer{Width: 8}.Layout),
				layout.Flexed(1, func(gtx C) D {
					gtx.Constraints.Min.X = 0
					return line(8, u.th.Label(12, c.Text, title).Medium().Wrapped(3).Layout,
						orNil(more != "", u.th.Label(12, c.TextLight, more).Wrapped(3).Layout))(gtx)
				}))
		}, line(6, actions...))(gtx)
	})
}

// serviceBanner says which engine this window drives, whenever the system
// service is installed (ServiceBanner.svelte). That the window shows something
// else than what receives on this machine cannot be sent away.
type serviceBanner struct {
	f         form
	dismissed bool
	busy      bool
}

func (b *serviceBanner) layout(gtx C, u *ui) D {
	f, t, link := &b.f, u.tr.T, u.s.link
	f.begin()
	settings := f.small(u, "settings", kit.Tertiary, t("background.bannerSettings"), false, func() { u.settings.show(u, tabBackground) })
	var rows []layout.FlexChild
	add := func(glyph string, col color.NRGBA, title, more string, actions ...layout.Widget) {
		rows = append(rows, layout.Rigid(func(gtx C) D { return u.banner(gtx, glyph, col, title, more, actions...) }))
	}
	driving := u.driving()
	switch {
	case driving && !b.dismissed:
		ports := listeningOn(u.s.service)
		if ports != "" {
			ports = " (" + ports + ")"
		}
		add("server", u.th.C.Accent, t("background.bannerDriving", "ports", ports),
			t(either(link.Sealed, "background.bannerDrivingSealedNote", "background.bannerDrivingNote")),
			settings, f.cross(u, "dismiss", t("common.close"), false, func() { b.dismissed = true }))
	case !driving && link.Installed && link.Reason != "":
		title, more, act := t("background.bannerUnreachable"), link.Detail, settings
		switch link.Reason {
		case "stopped":
			title, more = t("background.bannerStopped"), ""
			act = f.small(u, "start", kit.Tertiary, t("background.bannerStart"), b.busy, func() {
				u.elevated(&b.busy, u.app.StartSystemService, "background.started")
			})
		case "denied":
			title, more = t("background.bannerDenied"), ""
			act = f.small(u, "allow", kit.Tertiary, t("background.allow"), b.busy, func() {
				u.elevated(&b.busy, u.app.AllowServiceAccess, "background.allowed")
			})
		case "version":
			version := link.Detail
			if version == "" {
				version = "?"
			}
			title, more = t("background.bannerVersion", "version", version), ""
		case "notService":
			title, more = t("background.bannerNotService"), ""
		}
		add("triangle-alert", u.th.C.Warn, title, more, act)
	}
	if h := u.s.copy; driving && h.Kind == "toService" {
		if h.Running {
			add("database", u.th.C.Accent, t("background.copyToService", "percent", int(math.Round(copied(h)))), t("background.copyToServiceNote"))
		} else if h.Error != "" {
			add("database", u.th.C.Warn, t("background.copyStopped"), h.Error)
		}
	}
	if driving && link.CollectError != "" {
		add("triangle-alert", u.th.C.Warn, t("background.bannerCollect"), link.CollectError)
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
}

// copying takes how a copy of the history goes, and says so once this
// window's has reached the service: the history then holds all of it.
func (u *ui) copying(c models.HistoryCopy) {
	was := u.s.copy
	u.s.copy = c
	if was.Kind == "toService" && was.Running && c.Kind == "toService" && !c.Running && c.Error == "" {
		u.say(u.tr.T("background.copiedToService", "count", u.number(int(c.Added))), kit.StateGood)
		u.historyChanged()
	}
}

// updateBanner offers a newer version (UpdateBanner.svelte).
type updateBanner struct {
	f        form
	info     models.UpdateInfo
	on       bool
	notes    bool
	busy     bool
	progress int
	err      string
	asked    bool // whether to look, once in the window's life

	// read is the notes as Markdown, in the list that scrolls them.
	read []noteBlock
	list widget.List
}

// found takes a check's answer: a version the user chose to skip is not
// offered again.
func (b *updateBanner) found(info models.UpdateInfo, skipped string) {
	b.info, b.err, b.read = info, "", parseNotes(info.ReleaseNotes)
	b.on = info.HasUpdate && info.LatestVersion != skipped
}

// checkOnStart looks for a newer version when the settings say to, and the
// last time is long enough ago. That it failed is not worth a word.
func (u *ui) checkOnStart() {
	cfg := u.app.GetUpdateConfig()
	since := time.Since(time.Unix(cfg.LastCheckUnix, 0))
	if !cfg.AutoCheck || cfg.IntervalHours > 0 && cfg.LastCheckUnix > 0 && since < time.Duration(cfg.IntervalHours)*time.Hour {
		return
	}
	if info, err := u.app.CheckForUpdate(); err == nil {
		u.box.post(func() { u.updates.found(info, cfg.SkipVersion) })
	}
}

func (b *updateBanner) layout(gtx C, u *ui) D {
	if !b.on {
		return D{}
	}
	f, t, c := &b.f, u.tr.T, u.th.C
	f.begin()
	var actions []layout.Widget
	if b.info.ReleaseNotes != "" {
		actions = append(actions, f.small(u, "notes", kit.Ghost, t("update.releaseNotes"), false, func() { b.notes = !b.notes }))
	}
	if b.busy {
		actions = append(actions, fixed(170, column(3,
			u.th.Label(11, c.TextLight, t("update.downloading")+" "+u.number(b.progress)+"%").Layout, u.bar(float64(b.progress)/100, 5, c.Accent))))
	} else {
		actions = append(actions,
			f.small(u, "apply", kit.Primary, t(either(b.info.CanSelfApply, "update.install", "update.download")), false, func() {
				b.busy, b.progress, b.err = true, 0, ""
				u.do(u.app.DownloadAndApplyUpdate, func(err error) {
					b.busy = false // Installed, the application quits by itself.
					if err != nil {
						b.err = err.Error()
					}
				})
			}),
			f.small(u, "skip", kit.Ghost, t("update.skip"), false, func() {
				b.on = false
				go u.app.SkipUpdateVersion(b.info.LatestVersion)
			}),
			f.small(u, "later", kit.Ghost, t("update.later"), false, func() { b.on = false }))
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return u.banner(gtx, "download", c.Accent, t("update.available", "version", b.info.LatestVersion), "", actions...)
		}),
		layout.Rigid(func(gtx C) D {
			if b.err == "" {
				return D{}
			}
			return band(gtx, kit.Wash(c.Bad, 0.15), layout.Inset{Left: 12, Right: 12, Top: 5, Bottom: 5}, u.th.Label(12, c.Bad, b.err).Wrapped(3).Layout)
		}),
		layout.Rigid(func(gtx C) D {
			if !b.notes || b.info.ReleaseNotes == "" {
				return D{}
			}
			return band(gtx, c.Card, layout.Inset{Left: 12, Right: 12, Top: 8, Bottom: 8}, func(gtx C) D {
				gtx.Constraints.Max.Y = min(gtx.Constraints.Max.Y, gtx.Dp(300))
				b.list.Axis = layout.Vertical
				return material.List(u.th.Material(), &b.list).Layout(gtx, len(b.read), func(gtx C, i int) D { return u.noteView(gtx, b.read, i) })
			})
		}))
}
