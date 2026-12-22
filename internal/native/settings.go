package native

import (
	_ "embed"
	"encoding/json"
	"image"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/widget"

	"SyslogStudio/internal/anonymize"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
)

// settingsTab is a section of the settings, by its place in the list.
type settingsTab int

const (
	tabGeneral settingsTab = iota
	tabStorage
	tabBackups
	tabBackground
	tabSources
	tabDevices
	tabAgent
	tabAbout
	tabCount
)

var settingsTabs = [tabCount]struct{ key, icon string }{
	tabGeneral:    {"settings.general", "sliders-horizontal"},
	tabStorage:    {"settings.storage", "database"},
	tabBackups:    {"backup.tab", "archive"},
	tabBackground: {"background.tab", "server"},
	tabSources:    {"sources.tab", "route"},
	tabDevices:    {"sources.devicesTab", "network"},
	tabAgent:      {"native.agent.tab", "bot"},
	tabAbout:      {"settings.about", "circle-alert"},
}

// settingsDialog is Settings.svelte.
type settingsDialog struct {
	dlg   kit.Dialog
	open  bool
	tab   kit.Choice
	lists [tabCount]widget.List
	close widget.Clickable

	general    generalPane
	storage    storagePane
	backups    backupsPane
	background backgroundPane
	sources    sourcesPane
	devices    devicesPane
	agent      agentPane
	about      form
}

// show opens the settings on a section.
func (s *settingsDialog) show(u *ui, tab settingsTab) {
	s.open, s.tab.Selected = true, int(tab)
	s.enter(u)
}

// enter asks for what the settings show, if they are open.
func (s *settingsDialog) enter(u *ui) {
	if !s.open {
		return
	}
	s.general.enter(u)
	s.storage.enter(u)
	s.backups.enter(u)
	s.background.enter(u)
	s.sources.enter(u)
	s.devices.enter(u)
	s.agent.enter(u)
}

func (s *settingsDialog) layout(gtx C, u *ui) {
	if !s.open {
		return
	}
	s.tab.Update(gtx)
	items := make([]kit.NavItem, len(settingsTabs))
	for i, t := range settingsTabs {
		items[i] = kit.NavItem{Label: u.tr.T(t.key), Icon: t.icon}
	}
	tab := settingsTab(s.tab.Selected)
	var parts []layout.Widget
	switch tab {
	case tabGeneral:
		parts = s.general.parts(gtx, u)
	case tabStorage:
		parts = s.storage.parts(gtx, u)
	case tabBackups:
		parts = s.backups.parts(gtx, u)
	case tabBackground:
		parts = s.background.parts(u)
	case tabSources:
		parts = s.sources.parts(u)
	case tabDevices:
		parts = s.devices.parts(gtx, u)
	case tabAgent:
		parts = s.agent.parts(gtx, u)
	case tabAbout:
		parts = s.aboutParts(u)
	}
	u.shown = append(u.shown, &s.dlg)
	closed := s.close.Clicked(gtx)
	closed = s.dlg.Dismissed(gtx) || closed
	u.th.Dialog(&s.dlg, u.tr.T("settings.title")).WithIcon("settings").Wide(1000).Layout(gtx, func(gtx C) D {
		return layout.Flex{}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Max.X = gtx.Dp(190)
				gtx.Constraints.Min = gtx.Constraints.Max
				u.th.Nav(&s.tab, items).Layout(gtx)
				edge := gtx.Constraints.Max
				paint.FillShape(gtx.Ops, u.th.C.Border, clip.Rect{Min: image.Pt(edge.X-gtx.Dp(1), 0), Max: edge}.Op())
				return D{Size: edge}
			}),
			layout.Flexed(1, func(gtx C) D { return u.scrolled(gtx, &s.lists[tab], 9, parts) }),
		)
	}, atRight(u.th.Button(&s.close, kit.Secondary, u.tr.T("tls.close")).Layout))
	if u.escaped(gtx, &s.dlg) || closed {
		s.shut(u)
	}
}

// shut closes the settings, and keeps what was being typed in them.
func (s *settingsDialog) shut(u *ui) {
	s.storage.keep(u, true)
	s.backups.keep(u, true)
	s.open = false
}

// generalPane is the settings of this window and of the application in it.
type generalPane struct {
	loaded   bool // Nothing is drawn before.
	f        form
	dark     bool
	locale   string
	mode     string // of the time zone: auto, utc or manual
	zone     string
	notify   bool
	hidden   bool // anonymous
	closing  string
	update   models.UpdateConfig
	checking bool
	window   interfaceChoice
}

//go:embed zones.txt
var zoneNames string

func (p *generalPane) enter(u *ui) {
	p.loaded = false
	type answer struct {
		closing string
		update  models.UpdateConfig
	}
	p.window.enter(u) // First: the page is drawn once the next is known.
	read(u, func() answer { return answer{u.app.GetCloseAction(), u.app.GetUpdateConfig()} }, func(a answer) {
		p.closing, p.update, p.loaded = a.closing, a.update, true
	})
}

// systemZone is the machine's zone as IANA names it, or its abbreviation where
// the system does not say.
func systemZone() string {
	if tz := os.Getenv("TZ"); tz != "" {
		if _, err := time.LoadLocation(tz); err == nil {
			return tz
		}
	}
	if to, err := filepath.EvalSymlinks("/etc/localtime"); err == nil {
		if _, name, ok := strings.Cut(filepath.ToSlash(to), "/zoneinfo/"); ok {
			return name
		}
	}
	name, _ := time.Now().Zone()
	return name
}

// setZone changes the zone times are shown in, and keeps it where both windows
// read it.
func (u *ui) setZone(mode, zone string) {
	kept, _ := json.Marshal(struct {
		Mode string `json:"mode"`
		Zone string `json:"zone"`
	}{mode, zone})
	u.zone, u.zoneName = readZone(map[string]string{"timezone": string(kept)})
	u.zoneMode, u.zoneManual = mode, zone
	u.prefer("timezone", string(kept))
	u.logs.reshow()
}

func (p *generalPane) parts(gtx C, u *ui) []layout.Widget {
	if !p.loaded {
		return nil
	}
	f, t := &p.f, u.tr.T
	f.begin()
	p.dark, p.locale, p.hidden, p.notify = u.th.C.Dark, u.tr.Locale(), u.anonymous, u.bell.on.Load()
	p.mode = u.zoneMode

	var codes, names []string
	for _, l := range i18n.Languages {
		codes, names = append(codes, l.Code), append(names, l.Name)
	}
	parts := []layout.Widget{
		u.labelled(t("settings.theme"), taken(pick(f, u, "theme", &p.dark, []bool{true, false}, []string{t("settings.themeDark"), t("settings.themeLight")}, 220),
			&p.dark, u.setDark)),
		u.labelled(t("settings.language"), taken(pick(f, u, "language", &p.locale, codes, names, 220), &p.locale, u.setLocale)),
		u.labelled(t("settings.timezone"), taken(pick(f, u, "zone", &p.mode, []string{"auto", "utc", "manual"},
			[]string{t("settings.timezoneAuto", "zone", u.systemZone), t("settings.timezoneUTC"), t("settings.timezoneManual")}, 320),
			&p.mode, func(mode string) {
				zone := u.zoneManual
				if _, err := time.LoadLocation(zone); err != nil || zone == "" {
					zone = u.systemZone
				}
				if _, err := time.LoadLocation(zone); err != nil {
					zone = "UTC"
				}
				p.zone = zone
				u.setZone(mode, zone)
			})),
	}
	if p.mode == "manual" {
		if p.zone == "" {
			p.zone = u.zoneManual
		}
		parts = append(parts, p.zones(u)...)
	}
	now := gtx.Now.In(u.zone)
	abbreviation, _ := now.Zone()
	parts = append(parts,
		u.labelled("", u.hint(t("settings.timezoneHint"))),
		u.labelled(t("settings.timezonePreview"), u.th.Code(12, u.th.C.Text, u.at(now)+"  "+abbreviation+" (UTC"+now.Format("-07:00")+")").Layout),
		taken(f.tick(u, "notify", &p.notify, t("settings.systemNotifications")), &p.notify, func(on bool) {
			u.bell.on.Store(on)
			u.prefer("notifications", map[bool]string{true: "true", false: "false"}[on])
		}),
		u.labelled(t("close.setting"), taken(pick(f, u, "closing", &p.closing, []string{"ask", "background", "quit"},
			[]string{t("close.settingAsk"), t("close.settingBackground"), t("close.settingQuit")}, 320),
			&p.closing, func(a string) { u.saves.add(func() { u.app.SetCloseAction(a) }) })),
		u.labelled("", u.hint(t("close.backgroundHint"))),
	)
	parts = append(parts, p.window.parts(u, f)...)
	return append(parts,
		taken(f.tick(u, "anonymous", &p.hidden, t("anonymous.setting")), &p.hidden, func(on bool) { u.setAnonymous(gtx, on) }),
		u.hint(t("anonymous.hint")),
		orNil(u.anonymous, line(0, f.small(u, "reshuffle", kit.Secondary, t("anonymous.reshuffle"), false, func() {
			u.masks = anonymize.New()
			u.say(t("anonymous.reshuffled"), kit.StateGood)
		}))),
		taken(f.tick(u, "autocheck", &p.update.AutoCheck, t("settings.autoUpdateCheck")), &p.update.AutoCheck, func(bool) { p.keepUpdate(u) }),
		orNil(p.update.AutoCheck, u.labelled(t("settings.updateInterval"), taken(pick(f, u, "interval", &p.update.IntervalHours, []int{0, 24, 168},
			[]string{t("settings.intervalStartup"), t("settings.intervalDaily"), t("settings.intervalWeekly")}, 220),
			&p.update.IntervalHours, func(int) { p.keepUpdate(u) }))),
		line(12, p.check(u), u.th.Label(12, u.th.C.Muted, t("settings.version")+" "+u.version).Layout),
	)
}

// zones is the zone chosen by hand: a field, and the zones what is typed in it
// may mean, since a list of four hundred is not one to scroll.
func (p *generalPane) zones(u *ui) []layout.Widget {
	f := &p.f
	typed := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p.zone), " ", "_"))
	var may []layout.Widget
	known := p.zone == u.zoneManual
	for name := range strings.Lines(zoneNames) {
		name = strings.TrimSpace(name)
		if known || typed == "" || len(may) == 8 || !strings.Contains(strings.ToLower(name), typed) {
			continue
		}
		may = append(may, f.small(u, "zone."+name, kit.Secondary, name, false, func() {
			p.zone = name
			u.setZone("manual", name)
		}))
	}
	return []layout.Widget{
		u.labelled(u.tr.T("settings.timezoneZone"), f.text(u, "zone.name", &p.zone, "Europe/Paris", wide(320), wrong(!known && len(may) == 0))),
		orNil(len(may) > 0, u.labelled("", line(6, may...))),
	}
}

func (p *generalPane) keepUpdate(u *ui) {
	out := p.update
	u.saves.add(func() {
		// The version skipped and the date of the last check are not this form's.
		cfg := u.app.GetUpdateConfig()
		cfg.AutoCheck, cfg.IntervalHours = out.AutoCheck, out.IntervalHours
		u.app.SetUpdateConfig(cfg)
	})
}

func (p *generalPane) check(u *ui) layout.Widget {
	label := "settings.checkNow"
	if p.checking {
		label = "settings.checkingUpdates"
	}
	return p.f.small(u, "check", kit.Secondary, u.tr.T(label), p.checking, func() {
		p.checking = true
		u.checkUpdate(func(info models.UpdateInfo, err error) {
			p.checking = false
			switch {
			case err != nil:
				u.say(u.tr.T("settings.updateCheckFailed", "error", err.Error()), kit.StateBad)
			case info.HasUpdate:
				u.say(u.tr.T("update.available", "version", info.LatestVersion), kit.StateGood)
			default:
				u.say(u.tr.T("settings.upToDate"), kit.StateGood)
			}
		})
	})
}

// checkUpdate asks whether there is a newer version.
func (u *ui) checkUpdate(then func(models.UpdateInfo, error)) {
	type answer struct {
		info models.UpdateInfo
		err  error
	}
	ask(u, func() answer {
		info, err := u.app.CheckForUpdate()
		return answer{info, err}
	}, func(a answer) {
		if a.err == nil {
			// Asked for, a version skipped before is offered again.
			u.updates.found(a.info, "")
		}
		then(a.info, a.err)
	})
}

// taken has a change of v by the control w acted on.
func taken[T comparable](w layout.Widget, v *T, then func(T)) layout.Widget {
	return func(gtx C) D {
		was := *v
		d := w(gtx)
		if *v != was {
			then(*v)
		}
		return d
	}
}

// setLocale has the window speak another language, at once.
func (u *ui) setLocale(locale string) {
	if u.speak == nil || !slices.ContainsFunc(i18n.Languages, func(l i18n.Language) bool { return l.Code == locale }) {
		return
	}
	tr, err := u.speak(locale)
	if err != nil {
		u.say(err.Error(), kit.StateBad)
		return
	}
	u.tr = tr
	u.logs.reshow() // The groups' names are texts.
	go u.app.SetTrayLabels(tr.T("close.trayShow"), tr.T("close.trayQuit"))
	u.prefer("locale", locale)
}

const repository = "https://github.com/Wasabules/SyslogStudio"

func (s *settingsDialog) aboutParts(u *ui) []layout.Widget {
	s.about.begin()
	return []layout.Widget{
		u.th.Label(22, u.th.C.Text, appName).Bold().Layout,
		u.labelled(u.tr.T("settings.version"), u.th.Code(12, u.th.C.Text, u.version).Layout),
		u.labelled(u.tr.T("settings.license"), u.th.Label(12, u.th.C.Text, "MIT").Layout),
		u.labelled("GitHub", line(0, s.about.small(u, "github", kit.Ghost, strings.TrimPrefix(repository, "https://"), false, func() { go u.app.OpenURL(repository) }))),
	}
}
