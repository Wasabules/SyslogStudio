package native

import (
	"fmt"
	"image"
	"image/color"
	"log/slog"
	"strings"
	"time"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/anonymize"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
)

type (
	C = layout.Context
	D = layout.Dimensions
)

// pages are App.svelte's views, in the sidebar's order.
var pages = []struct{ key, icon string }{
	{"nav.logs", "logs"},
	{"nav.stats", "stats"},
	{"nav.alerts", "alerts"},
	{"nav.notify", "routing"},
	{"nav.simulator", "simulator"},
}

// The pages' places in pages.
const (
	pageLogs = iota
	pageStats
	pageAlerts
	pageRouting
	pageSimulator
)

// ui is the window. Everything in it belongs to the goroutine that draws; the
// others reach it through box.
type ui struct {
	th      *kit.Theme
	tr      *i18n.Catalog
	app     source
	version string
	box     mailbox
	s       state

	// deco is the title bar's buttons while the window draws its own, nil
	// while the system draws one.
	deco *widget.Decorations

	page      int
	nav       [5]navButton
	ghost     navButton
	gear      navButton
	theme     navButton
	anonymous bool
	showReal  widget.Clickable
	quit      widget.Clickable

	server serverControls
	logs   logsPage
	stats  statsPage
	alerts alertsPage

	routing   routingPage
	simulator simulatorPage

	settings settingsDialog
	tls      tlsDialog
	unlock   unlockScreen

	// The dialogs open, if any: a backup's destination, a backup to open, the
	// service to install or remove, a file to import.
	destination *destinationEditor
	opening     *backupDialog
	installing  *serviceDialog
	importing   *importDialog

	updates       updateBanner
	serviceBanner serviceBanner
	backupBanner  backupBanner
	rule          *ruleEditor
	question      confirm
	closing       closeDialog
	welcome       welcomeDialog
	// shown are the dialogs drawn so far in this frame, the one on top last,
	// and wasShown those of the frame before.
	shown, wasShown []*kit.Dialog

	// speak reads the interface's texts in another language.
	speak func(locale string) (*i18n.Catalog, error)

	// agents is the application as Settings > AI agent and the assistant ask it.
	agents interface {
		agentSource
		assistantSource
	}
	assist       assistantPanel
	assistButton navButton

	toasts kit.Toasts
	saves  queue

	// masks are the stand-ins anonymous mode shows; zone is where the times
	// shown are, and zoneName its name as an export is told it.
	masks    *anonymize.Mapping
	zone     *time.Location
	zoneName string
	// zoneMode and zoneManual are the preference it comes from, systemZone the
	// machine's own.
	zoneMode, zoneManual, systemZone string

	bell bell
}

func newUI(src source, tr *i18n.Catalog, prefs map[string]string, version string, wake func()) *ui {
	u := &ui{th: kit.NewTheme(), tr: tr, app: src, version: version, box: mailbox{wake: wake}}
	// The webview's rules for what it reads: dark unless light was chosen.
	u.th.SetDark(prefs["theme"] != "light")
	u.anonymous = prefs["anonymous"] == "true"
	u.masks = anonymize.New()
	u.zone, u.zoneName = readZone(prefs)
	u.zoneMode, u.zoneManual = readZoneChoice(prefs)
	u.systemZone = systemZone()
	u.bell.on.Store(prefs["notifications"] != "false")
	u.server.init()
	u.assist.init()
	u.logs.init(u, prefs)
	return u
}

// at is an instant as every list shows it, in the zone chosen.
func (u *ui) at(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.In(u.zone).Format("2006-01-02 15:04:05")
}

func (u *ui) number(n int) string { return i18n.FormatNumber(u.tr.Locale(), float64(n)) }

// say shows a passing message, from the goroutine that draws; tell does from
// any other.
func (u *ui) say(text string, kind kit.State) { u.toasts.Add(text, kind, time.Now()) }

func (u *ui) tell(text string, kind kit.State) { u.box.post(func() { u.say(text, kind) }) }

// prefer keeps a preference where both windows read it.
func (u *ui) prefer(key, value string) {
	u.saves.add(func() {
		if err := u.app.SavePreference(key, value); err != nil {
			slog.Warn("a preference was not kept", "preference", key, "error", err)
		}
	})
}

func (u *ui) setDark(dark bool) {
	u.th.SetDark(dark)
	name := "light"
	if dark {
		name = "dark"
	}
	u.prefer("theme", name)
}

func (u *ui) setAnonymous(gtx C, on bool) {
	u.anonymous = on
	value, said, kind := "false", "anonymous.off", kit.StateGood
	if on {
		value, said, kind = "true", "anonymous.active", kit.StateValue
	}
	u.prefer("anonymous", value)
	u.toasts.Add(u.tr.T(said), kind, gtx.Now)
}

// open goes to a page, which asks for what it shows.
func (u *ui) open(page int) {
	u.page = page
	switch page {
	case pageAlerts:
		u.alerts.enter(u)
	case pageRouting:
		u.routing.enter(u)
	case pageSimulator:
		u.simulator.enter(u)
	}
}

// update reads what the last frame's input asked for.
func (u *ui) update(gtx C) {
	for i := range u.nav {
		if u.nav[i].click.Clicked(gtx) {
			u.open(i)
		}
	}
	if u.theme.click.Clicked(gtx) {
		u.setDark(!u.th.C.Dark)
	}
	if u.ghost.click.Clicked(gtx) {
		u.setAnonymous(gtx, !u.anonymous)
	}
	if u.showReal.Clicked(gtx) {
		u.setAnonymous(gtx, false)
	}
	if u.gear.click.Clicked(gtx) {
		u.settings.show(u, tabGeneral)
	}
	if u.quit.Clicked(gtx) {
		go u.app.QuitApplication()
	}
	u.updateServer(gtx)
	u.lookForAssistant()
	u.updateAssistant(gtx)
}

// work does what other goroutines handed over.
func (u *ui) work() {
	for _, f := range u.box.take() {
		f()
	}
}

// nameTray has the tray's menu speak the window's language.
func (u *ui) nameTray() { u.app.SetTrayLabels(u.tr.T("close.trayShow"), u.tr.T("close.trayQuit")) }

// layout draws the window.
func (u *ui) layout(gtx C) D {
	defer u.th.Root(gtx).Pop()
	u.work()
	u.wasShown, u.shown = u.shown, u.wasShown[:0]
	u.update(gtx)

	// A Flex child is not clipped to its own area, so the background is
	// painted once, under everything.
	paint.FillShape(gtx.Ops, u.th.C.Bg, clip.Rect{Max: gtx.Constraints.Max}.Op())
	dims := layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return u.header(gtx, u.s.loaded && u.s.conflict == "" && !u.s.locked)
		}),
		layout.Flexed(1, func(gtx C) D {
			switch {
			case !u.s.loaded:
				return D{Size: gtx.Constraints.Max}
			case u.s.conflict != "":
				return u.conflictScreen(gtx)
			case u.s.locked:
				return u.unlock.layout(gtx, u)
			}
			return u.shell(gtx)
		}),
	)
	if u.s.loaded && u.s.conflict == "" && !u.s.locked {
		switch u.page {
		case pageLogs:
			u.logs.overlay(gtx)
		case pageRouting:
			u.routing.overlay(gtx, u)
		}
		u.settings.layout(gtx, u)
		u.tls.layout(gtx, u)
		if u.rule != nil && u.rule.layout(gtx, u) {
			u.rule = nil
		}
		if d := u.importing; d != nil && d.layout(gtx, u) {
			u.importing = nil
		}
		if d := u.destination; d != nil && d.layout(gtx, u) {
			u.destination = nil
		}
		if d := u.opening; d != nil && d.layout(gtx, u) {
			u.opening = nil
		}
		if d := u.installing; d != nil && d.layout(gtx, u) {
			u.installing = nil
		}
		u.welcome.layout(gtx, u)
		u.question.layout(gtx, u)
	}
	u.closing.layout(gtx, u) // Whatever is shown, a lock included.
	u.th.Toasts(&u.toasts).Layout(gtx)
	return dims
}

// shell is the sidebar and, beside it, the page.
func (u *ui) shell(gtx C) D {
	return layout.Flex{}.Layout(gtx,
		layout.Rigid(u.sidebar),
		layout.Flexed(1, func(gtx C) D { return u.withAssistant(gtx, u.pageView) }),
	)
}

// pageView is the page with the banners over it and the status bar under it.
func (u *ui) pageView(gtx C) D {
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D { return u.updates.layout(gtx, u) }),
		layout.Rigid(func(gtx C) D { return u.serviceBanner.layout(gtx, u) }),
		layout.Rigid(u.serverProblem),
		layout.Rigid(u.anonymousBanner),
		layout.Flexed(1, func(gtx C) D {
			switch u.page {
			case pageLogs:
				return u.logs.layout(gtx)
			case pageStats:
				return u.stats.layout(gtx, u)
			case pageAlerts:
				return u.alerts.layout(gtx, u)
			}
			if u.page == pageRouting {
				return u.routing.layout(gtx, u)
			}
			return u.simulator.layout(gtx, u)
		}),
		layout.Rigid(u.statusBar),
	)
}

// notice is a card in the middle of the room there is: an icon, a title, a
// text, and what can be done about it.
func (u *ui) notice(gtx C, glyph, title, body string, action layout.Widget) D {
	return layout.Center.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(460))
		return u.th.Card(gtx, 24, func(gtx C) D {
			children := []layout.FlexChild{
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return icon.Layout(gtx, glyph, 18, u.th.C.Accent) }),
						layout.Rigid(layout.Spacer{Width: 10}.Layout),
						layout.Rigid(u.th.Label(16, u.th.C.Text, title).Bold().Layout),
					)
				}),
				layout.Rigid(layout.Spacer{Height: 12}.Layout),
				layout.Rigid(u.th.Label(13, u.th.C.TextLight, body).Wrapped(12).Layout),
			}
			if action != nil {
				children = append(children,
					layout.Rigid(layout.Spacer{Height: 16}.Layout),
					layout.Rigid(func(gtx C) D { return layout.E.Layout(gtx, action) }))
			}
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
		})
	})
}

// conflictScreen stands in for the application when another SyslogStudio has
// its data directory (DataDirConflict.svelte): two engines on one database
// would both clean it up and both rewrite it.
func (u *ui) conflictScreen(gtx C) D {
	body := u.tr.T("background.conflictText") + "\n\n" + u.s.conflict
	return u.notice(gtx, "triangle-alert", u.tr.T("background.conflictTitle"), body,
		u.th.Button(&u.quit, kit.Primary, u.tr.T("background.conflictQuit")).Layout)
}

// navButton is one of the sidebar's, with the tip that names it.
type navButton struct {
	click widget.Clickable
	tip   kit.Tip
}

func (u *ui) sidebar(gtx C) D {
	size := image.Pt(u.sidebarWidth(gtx), gtx.Constraints.Max.Y)
	line := gtx.Dp(1)
	paint.FillShape(gtx.Ops, u.th.C.Cell, clip.Rect{Max: size}.Op())
	paint.FillShape(gtx.Ops, u.th.C.Border, clip.Rect{Min: image.Pt(size.X-line, 0), Max: size}.Op())
	gtx.Constraints = layout.Exact(size)

	column := func(children ...layout.FlexChild) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx, children...)
		})
	}
	gap := layout.Rigid(layout.Spacer{Height: 4}.Layout)
	var top []layout.FlexChild
	for i, p := range pages {
		top = append(top, layout.Rigid(func(gtx C) D {
			return u.navItem(gtx, &u.nav[i], p.icon, u.tr.T(p.key), "", i == u.page)
		}), gap)
	}
	themeIcon, themeTip := "moon", u.tr.T("nav.darkTheme")
	if u.th.C.Dark {
		themeIcon, themeTip = "sun", u.tr.T("nav.lightTheme")
	}
	ghostTip := u.tr.T("anonymous.enable")
	if u.anonymous {
		ghostTip = u.tr.T("anonymous.disable")
	}
	layout.Inset{Top: 8, Bottom: 8}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical, Spacing: layout.SpaceBetween, Alignment: layout.Middle}.Layout(gtx,
			column(top...),
			column(
				layout.Rigid(func(gtx C) D {
					if !u.assist.found {
						return D{}
					}
					return u.navItem(gtx, &u.assistButton, "message-square", "", u.tr.T("native.assistant.open"), u.assist.open)
				}),
				layout.Rigid(func(gtx C) D { return u.navItem(gtx, &u.ghost, "ghost", "", ghostTip, u.anonymous) }),
				layout.Rigid(func(gtx C) D {
					return u.navItem(gtx, &u.gear, "settings", "", u.tr.T("settings.title"), false)
				}),
				gap,
				layout.Rigid(func(gtx C) D { return u.navItem(gtx, &u.theme, themeIcon, "", themeTip, false) }),
			),
		)
	})
	return D{Size: size}
}

// navItem is .nav-btn: an icon, with its name under it when it has one, and a
// tip where it has not.
func (u *ui) navItem(gtx C, b *navButton, glyph, label, tip string, on bool) D {
	c := u.th.C
	draw := func(gtx C) D {
		return b.click.Layout(gtx, func(gtx C) D {
			fg := c.Muted
			if b.click.Hovered() {
				fg = c.TextLight
			}
			if on {
				fg = c.Accent
			}
			width := gtx.Constraints.Max.X - 2*gtx.Dp(navMargin)
			m := op.Record(gtx.Ops)
			gtx.Constraints = layout.Constraints{Min: image.Pt(width, 0), Max: image.Pt(width, gtx.Constraints.Max.Y)}
			dims := layout.Inset{Top: 8, Bottom: 8}.Layout(gtx, func(gtx C) D {
				if label == "" {
					return layout.Center.Layout(gtx, func(gtx C) D { return icon.Layout(gtx, glyph, 16, fg) })
				}
				return layout.Flex{Axis: layout.Vertical, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return icon.Layout(gtx, glyph, 18, fg) }),
					layout.Rigid(layout.Spacer{Height: 3}.Layout),
					layout.Rigid(func(gtx C) D { return u.navName(gtx, fg, label) }),
				)
			})
			call := m.Stop()
			if on && label != "" || b.click.Hovered() {
				kit.Fill(gtx, c.Hover(), image.Rectangle{Max: dims.Size}, gtx.Dp(6))
			}
			call.Add(gtx.Ops)
			if gtx.Focused(&b.click) {
				kit.FocusRing(gtx, u.th, dims.Size, gtx.Dp(6))
			}
			pointer.CursorPointer.Add(gtx.Ops)
			return dims
		})
	}
	if tip == "" {
		return draw(gtx)
	}
	return u.th.Tip(&b.tip, tip).Layout(gtx, draw)
}

// navName draws a name of the sidebar at its own width: a minimum would push
// it to the left of its icon, and a maximum would cut it.
func (u *ui) navName(gtx C, col color.NRGBA, name string) D {
	gtx.Constraints = layout.Constraints{Max: image.Pt(1<<16, gtx.Constraints.Max.Y)}
	return u.th.Label(9, col, strings.ToUpper(name)).Layout(gtx)
}

// sidebarWidth is .sidebar's 56 pixels, or what the longest of the names
// needs: "ENCAMINHAMENTO" fits 56 at no size that can be read.
func (u *ui) sidebarWidth(gtx C) int {
	widest := 0
	for _, p := range pages {
		m := op.Record(gtx.Ops)
		widest = max(widest, u.navName(gtx, u.th.C.Text, u.tr.T(p.key)).Size.X)
		m.Stop()
	}
	return max(gtx.Dp(56), widest+2*gtx.Dp(navMargin+2))
}

// navMargin is what is left of the sidebar at each side of a button.
const navMargin = 4 // dp

// lamp is a round light: green while something runs.
func lamp(gtx C, col color.NRGBA, size unit.Dp) D {
	s := image.Pt(gtx.Dp(size), gtx.Dp(size))
	paint.FillShape(gtx.Ops, col, clip.Ellipse{Max: s}.Op(gtx.Ops))
	return D{Size: s}
}

// anonymousBanner says what is on screen is not what was received
// (AnonymousBanner.svelte).
func (u *ui) anonymousBanner(gtx C) D {
	if !u.anonymous {
		return D{}
	}
	c := u.th.C
	m := op.Record(gtx.Ops)
	dims := layout.Inset{Left: 12, Right: 12, Top: 6, Bottom: 6}.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D { return icon.Layout(gtx, "ghost", 14, c.Accent) }),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Flexed(1, u.th.Label(12, c.Text, u.tr.T("anonymous.banner")).Wrapped(2).Layout),
			layout.Rigid(layout.Spacer{Width: 8}.Layout),
			layout.Rigid(u.th.Button(&u.showReal, kit.Tertiary, u.tr.T("anonymous.showReal")).Smaller().Layout),
		)
	})
	call := m.Stop()
	paint.FillShape(gtx.Ops, kit.Wash(c.Accent, 0.15), clip.Rect{Max: dims.Size}.Op())
	call.Add(gtx.Ops)
	return dims
}

// statusBar is the line under the page: what arrives, what is kept, and which
// build this is.
func (u *ui) statusBar(gtx C) D {
	size := image.Pt(gtx.Constraints.Max.X, gtx.Dp(28))
	c := u.th.C
	paint.FillShape(gtx.Ops, c.Card, clip.Rect{Max: size}.Op())
	paint.FillShape(gtx.Ops, c.Border, clip.Rect{Max: image.Pt(size.X, gtx.Dp(1))}.Op())
	gtx.Constraints = layout.Exact(size)

	word, col := u.tr.T("statusBar.stopped"), c.Inactive
	if u.s.status.Running {
		word, col = u.tr.T("statusBar.running"), c.Good
	}
	var right []string
	if u.s.status.Running {
		right = append(right, fmt.Sprintf("%.1f msg/s", u.s.stats.MessagesPerSec))
	}
	if u.s.storageReady {
		right = append(right,
			i18n.FormatNumber(u.tr.Locale(), float64(u.s.storage.MessageCount)),
			sizeText(u.s.storage.DatabaseSizeMB))
	} else {
		right = append(right, u.tr.T("statusBar.dbLoading"))
	}
	right = append(right, u.version)
	return layout.Inset{Left: 12, Right: 12}.Layout(gtx, func(gtx C) D {
		// Centred as a row: a Flex hands its height down to the labels as a
		// minimum, and a label draws at the top of what it is given.
		return layout.Center.Layout(gtx, func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return lamp(gtx, col, 7) }),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(u.th.Label(11, c.Muted, word).Layout),
				layout.Rigid(u.listening),
				layout.Flexed(1, func(gtx C) D { return D{Size: gtx.Constraints.Min} }),
				layout.Rigid(u.th.Label(11, c.Muted, strings.Join(right, "  ·  ")).Aligned(text.End).Layout),
			)
		})
	})
}

// sizeText is a size as LogViewer.svelte's formatSize writes it.
func sizeText(mb float64) string {
	switch {
	case mb < 0.01:
		return "< 0.01 MB"
	case mb < 1:
		return fmt.Sprintf("%.0f KB", mb*1024)
	case mb < 1024:
		return fmt.Sprintf("%.1f MB", mb)
	}
	return fmt.Sprintf("%.2f GB", mb/1024)
}
