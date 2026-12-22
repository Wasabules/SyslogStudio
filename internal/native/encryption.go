package native

import (
	"cmp"

	"gioui.org/layout"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// encryptionPane is the encryption of the database, in the storage settings
// (Settings.svelte), and its recovery key (RecoveryKeySettings.svelte).
type encryptionPane struct {
	f form
	// loaded is whether what follows is what is. Nothing is drawn before: an
	// answer that comes late undoes what was ticked meanwhile.
	loaded bool
	// on is what is, and wanted what the box says: between the two, a
	// password is asked for.
	on, wanted bool
	// clear says the window drives a service that keeps its messages
	// unencrypted; own is the window's own database, which sealing uses.
	clear bool
	own   models.OwnDatabase

	password, again   string
	fresh, freshAgain string
	changing          bool
	busy              bool
	err               string

	key        models.RecoveryKeyInfo
	keyBusy    bool
	keyProblem string
}

func (p *encryptionPane) enter(u *ui) {
	type found struct {
		on   bool
		link models.ServiceLink
		own  models.OwnDatabase
		key  models.RecoveryKeyInfo
	}
	read(u, func() found {
		return found{u.app.IsEncryptionEnabled(), u.app.GetServiceLink(), u.app.GetOwnDatabase(), u.app.GetRecoveryKey()}
	}, func(a found) {
		p.forget()
		p.on, p.wanted, p.own, p.key = a.on, a.on, a.own, a.key
		p.clear = a.link.Mode == "service" && !a.link.Sealed
		p.loaded, p.busy = true, false
	})
}

// forget lets go of the passwords typed.
func (p *encryptionPane) forget() {
	p.password, p.again, p.fresh, p.freshAgain, p.err, p.changing = "", "", "", "", "", false
}

func (p *encryptionPane) parts(u *ui) []layout.Widget {
	if !p.loaded {
		return nil
	}
	f, t := &p.f, u.tr.T
	entered := f.submitted()
	f.off = p.busy
	f.begin()
	secret := func(name string, v *string, hint string) layout.Widget {
		return f.secret(u, name, v, t(hint), wide(300))
	}
	problem := orNil(p.err != "", u.note(kit.StateBad, p.err))
	parts := []layout.Widget{layout.Spacer{Height: 6}.Layout, u.heading(t("encryption.title"))}
	// Enter does what the form's button does.
	act := func(name string, kind kit.ButtonKind, label string, do func()) layout.Widget {
		if entered && !p.busy {
			u.box.post(do)
		}
		return f.small(u, name, kind, label, p.busy, do)
	}

	switch {
	case p.clear:
		parts = append(parts, u.hint(t("encryption.serviceSeal")),
			orNil(p.own.Encrypted, u.hint(t("encryption.serviceSealOwnEncrypted"))),
			secret("password", &p.password, "encryption.password"),
			orNil(!p.own.Encrypted, secret("again", &p.again, "encryption.confirmPassword")),
			problem,
			act("seal", kit.Secondary, t(either(p.busy, "background.working", "encryption.serviceSealButton")), func() { p.seal(u) }))
	default:
		was := p.wanted
		parts = append(parts, taken(f.tick(u, "on", &p.wanted, t("encryption.enableEncryption")), &p.wanted, func(bool) { p.forget() }),
			u.hint(t("encryption.hint")))
		switch {
		case was && !p.on:
			parts = append(parts, secret("password", &p.password, "encryption.password"),
				secret("again", &p.again, "encryption.confirmPassword"), problem,
				act("enable", kit.Secondary, t("encryption.enable"), func() { p.enable(u) }))
		case !was && p.on:
			parts = append(parts, secret("password", &p.password, "encryption.password"), problem,
				act("disable", kit.Danger, t("encryption.disable"), func() { p.disable(u) }))
		case p.on && !p.changing:
			parts = append(parts, f.small(u, "change", kit.Secondary, t("encryption.changePassword"), p.busy, func() {
				p.forget()
				p.changing = true
			}))
		case p.on:
			parts = append(parts, secret("password", &p.password, "encryption.currentPassword"),
				secret("fresh", &p.fresh, "encryption.newPassword"),
				secret("freshAgain", &p.freshAgain, "encryption.confirmPassword"), problem,
				line(8, f.small(u, "keep", kit.Tertiary, t("backup.cancel"), p.busy, p.forget),
					act("changed", kit.Secondary, t("encryption.changePassword"), func() { p.change(u) })))
		}
	}
	return append(parts, p.recovery(u)...)
}

// typed says whether the passwords are written, and written twice alike, and
// why not where they are.
func (p *encryptionPane) typed(u *ui, fresh, again string, needed ...string) bool {
	p.err = ""
	for _, s := range append(needed, fresh) {
		if s == "" {
			p.err = u.tr.T("encryption.passwordRequired")
			return false
		}
	}
	if fresh != again {
		p.err = u.tr.T("encryption.passwordMismatch")
		return false
	}
	return true
}

// run does the work and, once done, starts from what is.
func (p *encryptionPane) run(u *ui, work func() error, done string, problem func(error) string) {
	if p.busy {
		return
	}
	p.busy, p.err = true, ""
	u.do(work, func(err error) {
		if err != nil {
			p.busy, p.err = false, problem(err)
			return
		}
		p.forget()
		u.say(u.tr.T(done), kit.StateGood)
		p.enter(u) // Busy until it is known what is, now.
	})
}

// warned asks before a password becomes the only way to the messages.
func (p *encryptionPane) warned(u *ui, do func()) {
	t := u.tr.T
	u.question.ask(t("encryption.warningTitle"),
		t("encryption.warningMessage")+"\n\n• "+t("encryption.warningPoint1")+"\n• "+t("encryption.warningPoint2")+"\n• "+t("encryption.warningPoint3"),
		t("encryption.warningConfirm"), do)
}

func (p *encryptionPane) enable(u *ui) {
	if !p.typed(u, p.password, p.again) {
		return
	}
	password := p.password
	p.warned(u, func() {
		p.run(u, func() error { return u.app.EnableEncryption(password) }, "encryption.enableSuccess", error.Error)
	})
}

func (p *encryptionPane) disable(u *ui) {
	if !p.typed(u, p.password, p.password) {
		return
	}
	password := p.password
	p.run(u, func() error { return u.app.DisableEncryption(password) }, "encryption.disableSuccess",
		func(error) string { return u.tr.T("encryption.wrongPassword") })
}

func (p *encryptionPane) change(u *ui) {
	if !p.typed(u, p.fresh, p.freshAgain, p.password) {
		return
	}
	old, fresh := p.password, p.fresh
	p.run(u, func() error { return u.app.ChangeEncryptionPassword(old, fresh) }, "encryption.changeSuccess", error.Error)
}

// seal has the service keep nothing it can read back. A password the window's
// own database already has needs no warning: nothing new hangs on it.
func (p *encryptionPane) seal(u *ui) {
	password := p.password
	do := func() {
		p.run(u, func() error { return u.app.SealServiceHistory(password) }, "encryption.serviceSealed", error.Error)
	}
	if p.own.Encrypted {
		if p.typed(u, password, password) {
			do()
		}
		return
	}
	if p.typed(u, password, p.again) {
		p.warned(u, do)
	}
}

func (p *encryptionPane) recovery(u *ui) []layout.Widget {
	f, t := &p.f, u.tr.T
	state := t("recovery.none")
	if p.key.Set {
		state = t("recovery.set", "id", p.key.ID, "when", cmp.Or(u.when(p.key.Created), p.key.Created))
	}
	create := func() {
		if !p.key.Set {
			p.makeKey(u)
			return
		}
		u.question.ask(t("recovery.title"), t("recovery.replaceConfirm"), t("recovery.replace"), func() { p.makeKey(u) })
	}
	kind := kit.Primary
	if p.key.Set {
		kind = kit.Secondary
	}
	return []layout.Widget{
		layout.Spacer{Height: 6}.Layout,
		u.heading(t("recovery.title")),
		u.hint(t("recovery.hint")),
		func(gtx C) D {
			ws := []layout.Widget{
				u.th.Label(12, u.th.C.TextLight, state).Layout,
				f.small(u, "key.create", kind, t(either(p.key.Set, "recovery.replace", "recovery.create")), p.keyBusy || p.busy, create),
			}
			if p.key.Set {
				ws = append(ws, f.small(u, "key.remove", kit.Danger, t("recovery.remove"), p.keyBusy || p.busy, func() {
					u.question.ask(t("recovery.title"), t("recovery.removeConfirm"), t("recovery.remove"), func() { p.removeKey(u) })
				}))
			}
			return kit.Flow(gtx, 8, ws...)
		},
		orNil(p.keyProblem != "", u.note(kit.StateBad, p.keyProblem)),
	}
}

func (p *encryptionPane) makeKey(u *ui) {
	p.keyBusy, p.keyProblem = true, ""
	var made models.RecoveryKeyInfo
	u.do(func() (err error) {
		made, err = u.app.CreateRecoveryKey()
		return err
	}, func(err error) {
		p.keyBusy = false
		switch {
		case err != nil:
			p.keyProblem = err.Error()
		case made.Set: // Cancelled in the file dialog otherwise.
			p.key = made
			u.say(u.tr.T("recovery.created"), kit.StateGood)
		}
	})
}

func (p *encryptionPane) removeKey(u *ui) {
	p.keyBusy, p.keyProblem = true, ""
	u.do(u.app.RemoveRecoveryKey, func(err error) {
		p.keyBusy = false
		if err != nil {
			p.keyProblem = err.Error()
			return
		}
		p.key = models.RecoveryKeyInfo{}
		u.say(u.tr.T("recovery.removed"), kit.StateGood)
	})
}
