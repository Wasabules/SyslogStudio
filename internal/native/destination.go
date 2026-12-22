package native

import (
	"cmp"
	"path/filepath"
	"strconv"

	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// destinationEditor is BackupDestinationEditor.svelte: a folder, or a server.
// A server is tested before it is saved, and met for the first time it shows
// its fingerprint, to be trusted by someone who can compare it: nobody is
// there to ask at three in the morning.
type destinationEditor struct {
	dlg  kit.Dialog
	list widget.List
	f    form

	d       models.BackupDestination
	is      bool // there already
	keyPath string
	busy    bool
	err     string
	check   *models.BackupDestinationCheck
}

func editDestination(d *models.BackupDestination) *destinationEditor {
	e := &destinationEditor{d: models.BackupDestination{Kind: "folder", Enabled: true}}
	if d != nil {
		e.d, e.is = *d, true
	}
	e.d.Keep, e.d.Auth, e.d.TLS = cmp.Or(e.d.Keep, 7), cmp.Or(e.d.Auth, "password"), cmp.Or(e.d.TLS, "explicit")
	return e
}

func (e *destinationEditor) defaultPort() int {
	switch {
	case e.d.Kind == "sftp":
		return 22
	case e.d.Kind == "ftps" && e.d.TLS == "implicit":
		return 990
	}
	return 21
}

func (e *destinationEditor) pinned() string {
	switch e.d.Kind {
	case "sftp":
		return e.d.HostKey
	case "ftps":
		return e.d.CertPin
	}
	return ""
}

// run tests the destination, and saves it when asked to: a server only once
// it answers, or when forced to.
func (e *destinationEditor) run(u *ui, save, force bool) {
	if e.busy {
		return
	}
	d, key := e.d, e.keyPath
	e.busy, e.err, e.check = true, "", nil
	var check *models.BackupDestinationCheck
	saved := false
	u.do(func() error {
		if d.Kind != "folder" && !force {
			c := u.app.TestBackupDestinationForm(d, key)
			if check = &c; !c.OK {
				return nil
			}
		}
		if !save {
			return nil
		}
		_, err := u.app.SaveBackupDestinationForm(d, key)
		saved = err == nil
		return err
	}, func(err error) {
		e.busy, e.check = false, check
		if err != nil {
			e.err = err.Error()
		}
		if saved {
			if u.destination == e {
				u.destination = nil
			}
			u.settings.backups.enter(u)
		}
	})
}

// trust pins what was seen, then tests again with it: the sign-in and the
// writing are still to be checked.
func (e *destinationEditor) trust(u *ui) {
	if e.d.Kind == "sftp" {
		e.d.HostKey = e.check.Fingerprint
	} else {
		e.d.CertPin = e.check.Fingerprint
	}
	e.run(u, true, false)
}

// chosen has a file dialog's answer put where it goes.
func (e *destinationEditor) chosen(u *ui, choose func() (string, error), put func(string)) {
	var path string
	u.do(func() (err error) { path, err = choose(); return err }, func(err error) {
		if err != nil {
			e.err = err.Error()
		} else if path != "" {
			put(path)
			e.check = nil
		}
	})
}

func (e *destinationEditor) layout(gtx C, u *ui) bool {
	f, t, d := &e.f, u.tr.T, &e.d
	f.off = e.busy
	if f.changed() && !e.busy {
		e.check, e.err = nil, "" // Of another server than the one written now.
	}
	f.begin()
	remote := d.Kind != "folder"

	kinds := make([]string, len(backupKinds))
	for i, k := range backupKinds {
		kinds[i] = u.kindName(k)
	}
	f.off = e.busy || e.is
	kind := taken(pick(f, u, "kind", &d.Kind, backupKinds, kinds, 220), &d.Kind, func(string) {
		// A pin belongs to a server and a way of reaching it.
		d.HostKey, d.CertPin, d.Cleartext = "", "", false
	})
	f.off = e.busy
	hint := t("backup.dest.namePlaceholder")
	if remote {
		hint = cmp.Or(d.Host, hint)
	}
	parts := []layout.Widget{
		u.labelled(t("backup.dest.kind"), kind),
		u.labelled(t("backup.dest.name"), f.text(u, "name", &d.Name, hint)),
	}
	if !remote {
		parts = append(parts,
			u.labelled(t("backup.folder"), beside(8, f.text(u, "path", &d.Path, t("backup.noFolder")),
				f.small(u, "choose", kit.Secondary, t("backup.choose"), e.busy, func() {
					e.chosen(u, u.app.SelectBackupDir, func(p string) { d.Path = p })
				}))),
			u.labelled("", u.hint(t("backup.dest.folderHint"))))
	} else {
		parts = append(parts, u.labelled(t("backup.dest.host"), beside(8, f.text(u, "host", &d.Host, "nas.example.lan"),
			f.maybe(u, "port", &d.Port, strconv.Itoa(e.defaultPort()), 65535, wide(90)))))
		if d.Kind == "ftps" {
			parts = append(parts, u.labelled(t("backup.dest.tls"), pick(f, u, "tls", &d.TLS, []string{"explicit", "implicit"},
				[]string{t("backup.dest.tlsExplicit"), t("backup.dest.tlsImplicit")}, 360)))
		}
		parts = append(parts, u.labelled(t("backup.dest.user"), f.text(u, "user", &d.User, "")))
		if d.Kind == "sftp" {
			parts = append(parts, u.labelled(t("backup.dest.auth"), pick(f, u, "auth", &d.Auth, []string{"password", "key"},
				[]string{t("backup.dest.authPassword"), t("backup.dest.authKey")}, 220)))
		}
		if d.Kind == "sftp" && d.Auth == "key" {
			file := ""
			switch {
			case e.keyPath != "":
				file = filepath.Base(e.keyPath)
			case d.HasSecret:
				file = t("backup.dest.keyKept")
			}
			parts = append(parts,
				u.labelled(t("backup.dest.key"), line(8, f.small(u, "key", kit.Secondary, t("backup.dest.chooseKey"), e.busy, func() {
					e.chosen(u, u.app.SelectSSHKeyFile, func(p string) { e.keyPath = p })
				}), orNil(file != "", u.th.Label(12, u.th.C.TextLight, file).Layout))),
				u.labelled(t("backup.dest.passphrase"), f.secret(u, "passphrase", &d.Passphrase, t("backup.dest.passphraseHint"))))
		} else {
			kept := ""
			if d.HasSecret {
				kept = t("backup.dest.passwordKept")
			}
			parts = append(parts, u.labelled(t("backup.dest.password"), f.secret(u, "secret", &d.Secret, kept)))
		}
		parts = append(parts, u.labelled(t("backup.dest.dir"), f.text(u, "dir", &d.Path, "backups/syslogstudio")))
		if pin := e.pinned(); pin != "" {
			parts = append(parts, u.labelled("", u.th.Code(11, u.th.C.Muted, t("backup.dest.trusted", "fingerprint", pin)).Wrapped(3).Layout))
		}
	}
	keeps := withValue([]int{3, 7, 14, 30, 60, 90}, d.Keep)
	names := make([]string, len(keeps))
	for i, n := range keeps {
		names[i] = t("backup.keepCopies", "count", n)
	}
	parts = append(parts, u.labelled(t("backup.keep"), pick(f, u, "keep", &d.Keep, keeps, names, 220)))
	if d.Kind == "ftp" {
		parts = append(parts, u.note(kit.StateBad, t("backup.dest.ftpWarningTitle")+"\n"+t("backup.dest.ftpWarning"),
			f.tick(u, "cleartext", &d.Cleartext, t("backup.dest.ftpAck"))))
	}
	if c := e.check; c != nil {
		detail := ""
		if c.Detail != "" {
			detail = "\n" + c.Detail
		}
		switch {
		case c.Unknown:
			parts = append(parts, u.note(kit.StateWarn,
				t("backup.dest.unknownTitle")+"\n"+t("backup.dest.unknown", "host", d.Host)+"\n\n"+c.Fingerprint+detail,
				f.small(u, "trust", kit.Primary, t("backup.dest.trust"), e.busy, func() { e.trust(u) })))
		case c.Changed:
			parts = append(parts, u.note(kit.StateBad,
				t("backup.dest.changedTitle")+"\n"+t("backup.dest.changed", "host", d.Host)+"\n\n"+e.pinned()+" → "+c.Fingerprint,
				f.small(u, "trust", kit.Danger, t("backup.dest.trustNew"), e.busy, func() { e.trust(u) })))
		case c.OK:
			parts = append(parts, u.note(kit.StateGood, t("backup.dest.testOk")))
		case c.Error != "":
			parts = append(parts, u.note(kit.StateBad, c.Error,
				f.small(u, "anyway", kit.Tertiary, t("backup.dest.saveAnyway"), e.busy, func() { e.run(u, true, true) })))
		}
	}
	parts = append(parts, orNil(e.err != "", u.note(kit.StateBad, e.err)))

	closed := false
	test := layout.Widget(func(C) D { return D{} })
	if remote {
		test = f.big(u, "test", kit.Secondary, t(either(e.busy, "backup.dest.testing", "backup.dest.test")), e.busy, func() { e.run(u, false, false) })
	}
	actions := ends(test, line(8,
		f.big(u, "cancel", kit.Ghost, t("backup.cancel"), e.busy, func() { closed = true }),
		f.big(u, "save", kit.Primary, t("backup.dest.save"), e.busy || !f.reads() || d.Kind == "ftp" && !d.Cleartext, func() { e.run(u, true, false) })))
	return u.modal(gtx, &e.dlg, t(either(e.is, "backup.dest.editTitle", "backup.dest.addTitle")), 640, &e.list, parts, actions) && !e.busy || closed
}
