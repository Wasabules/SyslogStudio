package native

import (
	"cmp"
	"fmt"
	"strings"

	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/native/kit"
)

// backgroundPane is BackgroundSettings.svelte: the two ways SyslogStudio keeps
// receiving without a window, in the session and as a system service.
type backgroundPane struct {
	f        form
	set      *models.BackgroundSettings
	listenOn bool // The service's own "start receiving when it starts".
	busy     bool
}

func (p *backgroundPane) enter(u *ui) {
	read(u, u.app.GetBackgroundSettings, func(s models.BackgroundSettings) { p.set = &s })
	go u.refreshService()
}

// refreshService asks which engine the window drives, and how the system
// service is.
func (u *ui) refreshService() {
	link := u.app.GetServiceLink()
	svc := u.app.GetSystemService()
	listenOn := link.Mode == "service" && u.app.GetListenOnStart()
	u.box.post(func() {
		u.s.link, u.s.service = link, &svc
		u.settings.background.listenOn = listenOn
	})
}

func (u *ui) driving() bool { return u.s.link.Mode == "service" }

// elevated runs what goes through the administrator prompt, and may take a
// while after it.
func (u *ui) elevated(busy *bool, work func() error, done string) {
	*busy = true
	u.do(work, func(err error) {
		*busy = false
		if err != nil {
			u.say(err.Error(), kit.StateBad)
		} else {
			u.say(u.tr.T(done), kit.StateGood)
		}
		u.settings.background.enter(u)
	})
}

// linuxTexts are those that say something else where the service is systemd's.
var linuxTexts = map[string]string{
	"background.serviceText": "background.serviceTextLinux", "background.mustBePerMachine": "background.mustBePerMachineLinux",
	"background.installStep1": "background.installStep1Linux", "background.installStep2": "background.installStep2Linux",
	"background.installStep4": "background.installStep4Linux", "background.installPlaintext": "background.installPlaintextLinux",
}

func (u *ui) serviceText(key string, args ...any) string {
	if k := linuxTexts[key]; k != "" && u.s.service != nil && u.s.service.Platform == "linux" {
		key = k
	}
	return u.tr.T(key, args...)
}

// listeningOn is the ports the service listens on.
func listeningOn(svc *models.SystemServiceInfo) string {
	var on []string
	if svc != nil && svc.Host != nil {
		for _, l := range svc.Host.Listeners {
			if l.Running {
				on = append(on, fmt.Sprintf("%s %d", strings.ToUpper(l.Protocol), l.Port))
			}
		}
	}
	return strings.Join(on, ", ")
}

func (p *backgroundPane) parts(u *ui) []layout.Widget {
	t := u.tr.T
	p.f.begin()
	return []layout.Widget{u.hint(t("background.intro")), u.card(p.session(u)), u.card(p.service(u))}
}

func (p *backgroundPane) session(u *ui) layout.Widget {
	f, t := &p.f, u.tr.T
	ws := []layout.Widget{u.heading(t("background.userTitle")), u.para(t("background.userText"))}
	if s := p.set; s != nil {
		keep := func(work func() error) {
			u.save(work, func(err error) {
				if err != nil {
					u.say(err.Error(), kit.StateBad)
				}
				p.enter(u)
			})
		}
		if s.LaunchAtLoginSupported {
			ws = append(ws, taken(f.tick(u, "login", &s.LaunchAtLogin, t("background.launchAtLogin")), &s.LaunchAtLogin, func(on bool) {
				keep(func() error { return u.app.SetLaunchAtLogin(on) })
			}), u.hint(t("background.launchAtLoginHint")),
				orNil(s.RegisteredElsewhere != "", u.note(kit.StateWarn, t("background.registeredElsewhere", "path", s.RegisteredElsewhere))))
		} else {
			ws = append(ws, u.hint(t("background.launchUnsupported")))
		}
		ws = append(ws, taken(f.tick(u, "auto", &s.AutoStartListeners, t("background.autoStart")), &s.AutoStartListeners, func(on bool) {
			keep(func() error { u.app.SetAutoStartListeners(on); return nil })
		}), u.hint(t("background.autoStartHint")),
			orNil(u.driving(), u.hint(t("background.autoStartDriving"))),
			orNil(!s.TrayAvailable, u.hint(t("background.noTray"))))
	}
	return column(8, ws...)
}

func (p *backgroundPane) service(u *ui) layout.Widget {
	f, t, c, svc := &p.f, u.tr.T, u.th.C, u.s.service
	ws := []layout.Widget{u.heading(t("background.serviceTitle"))}
	if svc == nil {
		return column(8, ws...)
	}
	if !svc.Supported {
		return column(8, append(ws, u.para(t("background.serviceUnsupported")))...)
	}
	running, driving := svc.State == "running", u.driving()
	state := map[string]string{"running": "background.stateRunning", "stopped": "background.stateStopped",
		"starting": "background.stateStarting", "stopping": "background.stateStopping"}[svc.State]
	state, col := cmp.Or(state, "background.stateUnknown"), c.Inactive
	switch {
	case !svc.Installed:
		state = "background.stateNotInstalled"
	case running:
		col = c.Good
	default:
		col = c.Bad
	}
	ports := listeningOn(svc)
	ws = append(ws, u.para(u.serviceText("background.serviceText", "dir", svc.DataDir)),
		line(8, func(gtx C) D { return lamp(gtx, col, 8) }, u.th.Label(13, c.Text, t(state)).Bold().Layout,
			orNil(running && ports != "", u.th.Label(12, c.Muted, "· "+t("background.listening", "list", ports)).Layout)))
	if h := svc.Host; h != nil {
		if running {
			ws = append(ws, u.hint(t("background.received", "count", u.number(int(h.Messages)))))
		}
		if in := h.Inbox; in != nil {
			mb := func(bytes int64) string {
				return i18n.FormatNumber(u.tr.Locale(), float64(bytes*10/(1<<20))/10)
			}
			ws = append(ws, u.hint(t(either(in.Sealed, "background.inboxSealed", "background.inboxLeft"),
				"batches", u.number(in.Batches), "size", mb(in.Bytes), "quota", mb(in.Quota))))
			switch {
			case in.Dropped > 0:
				ws = append(ws, u.note(kit.StateBad, t("background.inboxDropped", "count", u.number(int(in.Dropped)), "error", in.Error)))
			case in.Quota > 0 && in.Bytes*5 >= in.Quota*4:
				ws = append(ws, u.note(kit.StateWarn, t("background.inboxFilling")))
			}
		}
		ws = append(ws, orNil(svc.Installed && !running && h.Error != "", u.note(kit.StateBad, t("background.lastError", "error", h.Error))))
	}
	ws = append(ws,
		orNil(svc.Installed && !svc.ExecutableMatches && svc.Executable != "", u.note(kit.StateWarn, t("background.otherCopy", "path", svc.Executable))),
		orNil(!svc.CanInstall, u.note(kit.StateWarn, u.serviceText("background.mustBePerMachine"))))
	if driving {
		ws = append(ws, taken(f.tick(u, "listenOn", &p.listenOn, t("background.listenOnStart")), &p.listenOn, func(on bool) {
			u.saves.add(func() { u.app.SetListenOnStart(on) })
		}), u.hint(t("background.listenOnStartHint")))
	}

	var actions []layout.Widget
	act := func(name string, kind kit.ButtonKind, label string, work func() error, done string) {
		actions = append(actions, f.small(u, name, kind, t(label), p.busy, func() { u.elevated(&p.busy, work, done) }))
	}
	if !svc.Installed {
		actions = append(actions, f.small(u, "install", kit.Primary, t("background.install"), !svc.CanInstall || p.busy, func() { u.askInstall() }))
	} else {
		if !driving {
			// The service's settings are what a driving window shows: nothing
			// is left to copy over them.
			actions = append(actions, u.tipped(member(&f.tips, "update"), t("background.updateHint"),
				f.small(u, "update", kit.Secondary, t("background.update"), !svc.CanInstall || p.busy, func() { u.askInstall() })))
			if u.s.link.Reason == "denied" {
				act("allow", kit.Primary, "background.allow", u.app.AllowServiceAccess, "background.allowed")
			}
		}
		if running {
			act("stop", kit.Secondary, "background.stop", u.app.StopSystemService, "background.stopped")
		} else {
			act("start", kit.Secondary, "background.start", u.app.StartSystemService, "background.started")
		}
		actions = append(actions, f.small(u, "uninstall", kit.Danger, t("background.uninstall"), p.busy, func() { u.askUninstall() }))
	}
	ws = append(ws, line(8, append(actions, orNil(p.busy, u.th.Label(12, c.Muted, t("background.working")).Layout))...),
		orNil(svc.Installed, u.hint(t(either(driving, "background.viewerDriving", "background.viewerLocal")))))
	return column(8, ws...)
}

// serviceDialog installs the service, or removes it: what will happen, and
// what becomes of the messages.
type serviceDialog struct {
	dlg    kit.Dialog
	list   widget.List
	f      form
	remove bool

	// Installing: whether the database here is encrypted, stays so, and
	// whether its messages go to the service.
	encrypted, seal, accepted, bring bool

	// Removing: whether the service's data goes with it, and its messages
	// come back first, into a database opened with password.
	purge, back  bool
	ownEncrypted bool
	password     string
	busy         bool
	err          string
}

func (u *ui) askInstall() {
	d := &serviceDialog{seal: true, bring: true}
	ask(u, u.app.IsEncryptionEnabled, func(on bool) {
		d.encrypted = on
		u.installing = d
	})
}

func (u *ui) askUninstall() {
	d := &serviceDialog{remove: true, back: true}
	if !u.driving() || u.s.link.Sealed {
		u.installing = d
		return
	}
	// Shown once it is known whether a password is needed: before that, its
	// button would remove the service without asking for one.
	ask(u, u.app.GetOwnDatabase, func(o models.OwnDatabase) {
		d.ownEncrypted = o.Encrypted
		u.installing = d
	})
}

func (d *serviceDialog) layout(gtx C, u *ui) bool {
	if u.s.service == nil {
		return true
	}
	d.f.off = d.busy
	d.f.begin()
	if d.remove {
		return d.uninstall(gtx, u)
	}
	return d.install(gtx, u)
}

func (d *serviceDialog) install(gtx C, u *ui) bool {
	f, t, svc := &d.f, u.tr.T, u.s.service
	steps := []string{u.serviceText("background.installStep1"), u.serviceText("background.installStep2"), t("background.installStep3"),
		u.serviceText("background.installStep4"), t("background.installStep5"), t("background.installStep6")}
	for i, s := range steps {
		steps[i] = fmt.Sprintf("%d. %s", i+1, s)
	}
	parts := []layout.Widget{u.para(t("background.installWill")), u.para(strings.Join(steps, "\n"))}
	sealed := d.encrypted && d.seal
	plain := u.note(kit.StateWarn, u.serviceText("background.installPlaintext", "dir", svc.DataDir))
	switch {
	case d.encrypted:
		parts = append(parts, u.heading(t("background.installEncryption")),
			pick(f, u, "seal", &d.seal, []bool{true, false}, []string{t("background.installSealed"), t("background.installClear")}, 460),
			orNil(sealed, u.hint(t("background.installSealedHint"))),
			orNil(sealed, u.para(t("background.installHistorySealed"))),
			orNil(!sealed, plain),
			orNil(!sealed, f.tick(u, "accept", &d.accepted, t("background.installAccept"))),
			orNil(!sealed, u.para(t("background.installNotCopiedEncrypted"))))
	default:
		parts = append(parts, plain, f.tick(u, "bring", &d.bring, t("background.installBringHistory")),
			u.hint(t(either(d.bring, "background.installBringHistoryHint", "background.installNotCopied"))))
	}
	title, word, done := "background.installTitle", "background.installConfirm", "background.installed"
	if svc.Installed {
		title, word, done = "background.update", "background.update", "background.updated"
	}
	closed := false
	return u.modal(gtx, &d.dlg, t(title), 600, &d.list, parts, atRight(line(8,
		f.big(u, "cancel", kit.Ghost, t("background.cancel"), false, func() { closed = true }),
		f.big(u, "go", kit.Primary, t(word), d.encrypted && !d.seal && !d.accepted, func() {
			closed = true
			bring := !d.encrypted && d.bring
			u.elevated(&u.settings.background.busy, func() error { return u.app.InstallSystemService(sealed, bring) }, done)
		})))) || closed
}

func (d *serviceDialog) uninstall(gtx C, u *ui) bool {
	f, t := &d.f, u.tr.T
	driving, sealed := u.driving(), u.s.link.Sealed
	back := driving && (sealed || d.back)
	needed := driving && !sealed && d.back && d.ownEncrypted
	parts := []layout.Widget{u.para(t("background.uninstallText"))}
	switch {
	case driving && !sealed:
		parts = append(parts, f.tick(u, "back", &d.back, t("background.uninstallBringBack")), u.hint(t("background.uninstallBringBackHint")),
			orNil(needed, f.secret(u, "password", &d.password, t("background.uninstallPassword"))))
	case driving:
		parts = append(parts, u.para(t("background.uninstallSealedCollect")))
	default:
		parts = append(parts, u.note(kit.StateWarn, t("background.uninstallNotDriving")))
	}
	parts = append(parts, f.tick(u, "purge", &d.purge, t("background.uninstallPurge")),
		orNil(d.purge && !back, u.note(kit.StateWarn, t("background.uninstallPurgeLoses"))))
	if h := u.s.copy; d.busy && h.Running && h.Kind == "fromService" {
		parts = append(parts, column(4, u.hint(t("background.copyFromService", "percent", int(copied(h)))), u.bar(copied(h)/100, 6, u.th.C.Accent)))
	} else {
		parts = append(parts, orNil(d.busy, u.hint(t("background.working"))))
	}
	parts = append(parts, orNil(d.err != "", u.note(kit.StateBad, d.err)))
	closed := false
	return u.modal(gtx, &d.dlg, t("background.uninstallTitle"), 560, &d.list, parts, atRight(line(8,
		f.big(u, "cancel", kit.Ghost, t("background.cancel"), d.busy, func() { closed = true }),
		f.big(u, "go", kit.Danger, t("background.uninstallConfirm"), d.busy || needed && d.password == "", func() {
			password := ""
			if needed {
				password = d.password
			}
			purge := d.purge
			d.busy, d.err = true, ""
			u.settings.background.busy = true
			// It stays open while the messages come back, and says there what
			// went wrong: a mistyped password, say.
			u.do(func() error { return u.app.UninstallSystemService(purge, back, password) }, func(err error) {
				d.busy, u.settings.background.busy = false, false
				if err != nil {
					d.err = err.Error()
				} else {
					u.installing = nil
					u.say(t("background.uninstalled"), kit.StateGood)
				}
				u.settings.background.enter(u)
			})
		})))) && !d.busy || closed
}
