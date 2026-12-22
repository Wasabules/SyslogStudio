package native

import (
	"cmp"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// backupsPane is BackupSettings.svelte: where copies of the database go, when,
// what opens them, and the copies there are.
type backupsPane struct {
	f       form
	cfg     models.BackupConfig
	kept    models.BackupConfig // as last saved
	listing models.BackupListing
	asking  bool
	loaded  bool
	err     string
}

func (p *backupsPane) enter(u *ui) {
	read(u, u.app.GetBackupConfig, func(cfg models.BackupConfig) {
		cfg.Schedule.Every = cmp.Or(cfg.Schedule.Every, models.CleanupDaily)
		cfg.Schedule.At = cmp.Or(cfg.Schedule.At, "03:00")
		cfg.Schedule.MonthDay = max(1, cfg.Schedule.MonthDay)
		p.cfg, p.kept, p.loaded, p.err = cfg, cfg, true, ""
	})
	ask(u, u.app.GetBackupStatus, func(s models.BackupStatus) { u.s.backup = s })
	p.refresh(u)
}

// refresh asks every destination what it holds: a server may take its time.
func (p *backupsPane) refresh(u *ui) {
	if p.asking {
		return
	}
	p.asking = true
	ask(u, u.app.ListBackups, func(l models.BackupListing) { p.asking, p.listing = false, l })
}

// backingUp takes the engine's word on the backup that runs, and says at its
// end what did not get where.
func (u *ui) backingUp(s models.BackupStatus) {
	was := u.s.backup.Running
	u.s.backup = s
	if !was || s.Running {
		return
	}
	for _, d := range s.Destinations {
		if failed(d) {
			u.say(u.tr.T("backup.errorAt", "name", d.Name, "error", d.LastError), kit.StateBad)
		}
	}
	if u.settings.open {
		u.settings.backups.refresh(u)
	}
}

// failed says whether the last a destination was sent did not get there.
func failed(d models.BackupDestinationStatus) bool {
	if d.LastError == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, d.LastAt)
	fail, _ := time.Parse(time.RFC3339Nano, d.LastFailAt)
	return err != nil || !fail.Before(at)
}

// keep saves the schedule once nothing is being typed in it. A refusal leaves
// it as it was.
func (p *backupsPane) keep(u *ui, now bool) {
	if !now || !p.f.reads() || p.cfg.Enabled == p.kept.Enabled && p.cfg.Schedule == p.kept.Schedule {
		return
	}
	next, was := p.cfg, p.kept
	p.kept, p.err = next, ""
	u.save(func() error { return u.app.SetBackupConfig(next) }, func(err error) {
		if err != nil {
			p.err = err.Error()
			p.cfg.Enabled, p.cfg.Schedule, p.kept = was.Enabled, was.Schedule, was
		}
	})
}

// try runs something short, and shows why it could not be done.
func (p *backupsPane) try(u *ui, work func() error, then func()) {
	p.err = ""
	u.do(work, p.done(then))
}

// change is try for the destinations, kept in the order they were changed. It
// is not for what may wait for somebody, like a file dialog: every setting
// changed meanwhile would wait with it.
func (p *backupsPane) change(u *ui, work func() error, then func()) {
	p.err = ""
	u.save(work, p.done(then))
}

func (p *backupsPane) done(then func()) func(error) {
	return func(err error) {
		if err != nil {
			p.err = err.Error()
			return
		}
		then()
	}
}

var backupKinds = []string{"folder", "sftp", "ftps", "ftp"}

func (u *ui) kindName(kind string) string {
	switch kind {
	case "folder":
		return u.tr.T("backup.dest.kindFolder")
	case "ftp":
		return u.tr.T("backup.dest.kindFtp")
	}
	return strings.ToUpper(kind)
}

// targetOf is where a destination points, as people write it.
func targetOf(d models.BackupDestination) string {
	if d.Kind == "folder" {
		return d.Path
	}
	s := d.Kind + "://"
	if d.User != "" {
		s += d.User + "@"
	}
	s += d.Host
	if d.Port != 0 {
		s += ":" + strconv.Itoa(d.Port)
	}
	if d.Path != "" {
		s += "/" + strings.TrimPrefix(d.Path, "/")
	}
	return s
}

// backupPhases is what a backup says it is at.
var backupPhases = map[string]string{
	"snapshot": "backup.phaseSnapshot", "encrypt": "backup.phaseEncrypt", "verify": "backup.phaseVerify",
	"upload": "backup.phaseUpload", "open": "backup.phaseOpen", "restore": "backup.phaseRestore", "merge": "backup.phaseMerge",
}

// advance is how far something has got, under the words for what it is at.
func (u *ui) advance(phase, target string, percent float64) layout.Widget {
	label := ""
	if k := backupPhases[phase]; k != "" {
		label = u.tr.T(k, "name", target)
	}
	return column(4, u.th.Label(12, u.th.C.TextLight, label).Layout, u.bar(percent/100, 6, u.th.C.Accent))
}

func (p *backupsPane) parts(gtx C, u *ui) []layout.Widget {
	if !p.loaded {
		return nil
	}
	f, t, c, st := &p.f, u.tr.T, u.th.C, u.s.backup
	p.keep(u, !f.typing(gtx) || f.submitted())
	f.begin()
	none := len(p.cfg.Destinations) == 0

	parts := []layout.Widget{
		u.hint(t("backup.intro")),
		ends(u.heading(t("backup.dest.title")), f.small(u, "add", kit.Secondary, t("backup.dest.add"), false, func() {
			u.destination = editDestination(nil)
		})),
		orNil(none, u.empty(t("backup.dest.none"))),
	}
	for _, d := range p.cfg.Destinations {
		parts = append(parts, p.destination(u, d))
	}
	f.off = none
	parts = append(parts, f.tick(u, "auto", &p.cfg.Enabled, t("backup.auto")))
	f.off = false
	if p.cfg.Enabled {
		parts = append(parts,
			u.labelled(t("backup.every"), pick(f, u, "every", &p.cfg.Schedule.Every,
				[]string{models.CleanupDaily, models.CleanupWeekly, models.CleanupMonthly},
				[]string{t("storage.daily"), t("storage.weekly"), t("storage.monthly")}, 260)),
			u.labelled("", u.schedule(f, &p.cfg.Schedule)))
	}

	lock := u.hint(t(cmp.Or(map[string]string{"both": "backup.lockBoth", "password": "backup.lockPassword", "key": "backup.lockKey"}[st.Lock], "backup.lockNone")))
	if st.Lock == "none" {
		lock = u.note(kit.StateWarn, t("backup.lockNone"))
	}
	busy := u.s.copy.Running
	parts = append(parts, lock, u.card(column(8,
		orNil(st.Running, u.advance(st.Phase, st.Target, st.Percent)),
		orNil(st.Next != "", u.hint(t("backup.next", "when", u.when(st.Next)))),
		line(8,
			f.small(u, "now", kit.Primary, t("backup.now"), none || st.Running, func() {
				p.try(u, u.app.BackupNow, func() { u.say(t("backup.started"), kit.StateGood) })
			}),
			f.small(u, "openFile", kit.Secondary, t("backup.openFile"), false, func() { p.openFile(u, toView) }),
			u.tipped(member(&f.tips, "importFile"), t("backup.importFileHint"),
				f.small(u, "importFile", kit.Secondary, t("backup.importFile"), busy, func() { p.openFile(u, toImport) }))))),
		orNil(p.err != "", u.note(kit.StateBad, p.err)),
		ends(u.heading(t("backup.list")), f.small(u, "refresh", kit.Secondary, t("backup.refresh"), p.asking, func() { p.refresh(u) })))

	groups := 0
	group := func(name string, files []models.BackupFile, problem string) {
		if len(files) == 0 && problem == "" {
			return
		}
		groups++
		parts = append(parts, u.th.Label(12, c.Muted, name).Bold().Layout,
			orNil(problem != "", u.th.Label(12, c.Bad, t("backup.unreachable", "error", problem)).Wrapped(4).Layout))
		for _, b := range files {
			parts = append(parts, p.file(u, b, st.Running, busy))
		}
	}
	at := func(id string) []models.BackupFile {
		var out []models.BackupFile
		for _, b := range p.listing.Files {
			if b.Destination == id {
				out = append(out, b)
			}
		}
		return out
	}
	for _, d := range p.cfg.Destinations {
		problem := ""
		if i := slices.IndexFunc(p.listing.Problems, func(x models.BackupProblem) bool { return x.Destination == d.ID }); i >= 0 {
			problem = p.listing.Problems[i].Error
		}
		group(d.Name, at(d.ID), problem)
	}
	group(t("backup.safetyGroup"), at(""), "")
	if groups == 0 {
		parts = append(parts, u.empty(t(either(p.asking, "backup.listing", "backup.listEmpty"))))
	}
	return parts
}

func (p *backupsPane) destination(u *ui, d models.BackupDestination) layout.Widget {
	f, t, c := &p.f, u.tr.T, u.th.C
	var st models.BackupDestinationStatus
	for _, s := range u.s.backup.Destinations {
		if s.ID == d.ID {
			st = s
		}
	}
	var last layout.Widget
	switch {
	case failed(st):
		last = u.th.Label(11, c.Bad, t("backup.failed", "when", u.when(st.LastFailAt), "error", st.LastError)).Wrapped(4).Layout
	case st.LastAt != "":
		last = u.th.Label(11, c.Good, t("backup.last", "when", u.when(st.LastAt), "size", roundSize(st.LastSizeMB),
			"seconds", fmt.Sprintf("%.1f", float64(st.LastTookMs)/1000))).Wrapped(3).Layout
	}
	kind := c.TextLight
	if d.Kind == "ftp" {
		kind = c.Warn
	}
	enabled := d.Enabled
	return u.card(faded(!d.Enabled, ends(
		column(4,
			line(8, u.chip(u.kindName(d.Kind), kind), u.th.Label(13, c.Text, d.Name).Medium().Layout),
			u.th.Code(11, c.Muted, u.masked(targetOf(d))).Wrapped(2).Layout,
			last),
		line(8,
			taken(f.tick(u, "on."+d.ID, &enabled, t("backup.dest.enabled")), &enabled, func(on bool) {
				d.Enabled = on
				p.change(u, func() error { _, err := u.app.SaveBackupDestinationForm(d, ""); return err }, func() { p.enter(u) })
			}),
			f.small(u, "edit."+d.ID, kit.Secondary, t("backup.dest.edit"), false, func() { u.destination = editDestination(&d) }),
			f.small(u, "delete."+d.ID, kit.Danger, t("backup.dest.delete"), false, func() {
				u.question.ask(t("backup.dest.delete"), t("backup.dest.deleteConfirm", "name", d.Name), t("backup.dest.delete"), func() {
					p.change(u, func() error { return u.app.DeleteBackupDestination(d.ID) }, func() { p.enter(u) })
				})
			})))))
}

func (p *backupsPane) file(u *ui, b models.BackupFile, running, copying bool) layout.Widget {
	f, t := &p.f, u.tr.T
	lock := map[string]string{"both": "backup.lockLabelBoth", "password": "backup.lockLabelPassword", "key": "backup.lockLabelKey", "none": "backup.lockLabelNone"}[b.Lock]
	name := b.Destination + "/" + cmp.Or(b.Path, b.Name)
	return u.card(ends(
		line(8, u.th.Label(13, u.th.C.Text, u.when(b.Created)).Medium().Layout,
			u.th.Label(12, u.th.C.Muted, roundSize(b.SizeMB)+" · "+t(cmp.Or(lock, "backup.lockLabelUnknown"))).Layout,
			orNil(b.SafetyCopy, u.chip(t("backup.safety"), u.th.C.Accent))),
		line(8,
			f.small(u, "view."+name, kit.Secondary, t("backup.open"), false, func() { u.openBackup(b, toView) }),
			u.tipped(member(&f.tips, "import."+name), t("backup.importHint"),
				f.small(u, "import."+name, kit.Secondary, t("backup.import"), copying, func() { u.openBackup(b, toImport) })),
			f.small(u, "restore."+name, kit.Danger, t("backup.restore"), running, func() { u.openBackup(b, toRestore) }))))
}

func (p *backupsPane) openFile(u *ui, purpose backupPurpose) {
	var b models.BackupFile
	p.try(u, func() error {
		path, err := u.app.SelectBackupFile()
		if err != nil || path == "" {
			return err
		}
		b, err = u.app.DescribeBackup(path)
		return err
	}, func() {
		if b.Name != "" || b.Path != "" { // Cancelled otherwise.
			u.openBackup(b, purpose)
		}
	})
}

// backupPurpose is what a copy is opened for.
type backupPurpose int

const (
	toView backupPurpose = iota
	toImport
	toRestore
)

// backupDialog is BackupOpenDialog.svelte: what a copy is, what opens it, and
// what will happen to the database.
type backupDialog struct {
	dlg     kit.Dialog
	list    widget.List
	f       form
	file    models.BackupFile
	purpose backupPurpose

	byKey             bool
	password, keyPath string
	retention         int
	busy              bool
	err               string
	aimed             bool
}

func (u *ui) openBackup(b models.BackupFile, purpose backupPurpose) {
	d := &backupDialog{file: b, purpose: purpose, byKey: b.Lock == "key"}
	u.opening = d
	if purpose != toView {
		ask(u, u.app.GetStorageConfig, func(c models.StorageConfig) { d.retention = c.RetentionDays })
	}
}

func (d *backupDialog) ref() models.BackupRef {
	if d.file.Destination != "" {
		return models.BackupRef{Destination: d.file.Destination, Name: d.file.Name}
	}
	return models.BackupRef{Path: d.file.Path}
}

func (d *backupDialog) run(u *ui) {
	password, key, ref := d.password, d.keyPath, d.ref()
	if d.byKey || d.file.Lock == "none" {
		password = ""
	}
	if !d.byKey || d.file.Lock == "none" {
		key = ""
	}
	d.busy, d.err, u.s.opened = true, "", 0
	var view models.BackupView
	var done models.HistoryCopy
	u.do(func() (err error) {
		switch d.purpose {
		case toView:
			view, err = u.app.OpenBackup(ref, password, key)
		case toImport:
			done, err = u.app.ImportBackup(ref, password, key)
		case toRestore:
			if err = u.app.RestoreBackupFile(ref, password, key); err == nil && u.app.GetBackupView().Open {
				// The database is that backup now: the history shows it.
				u.app.CloseBackup()
			}
		}
		return err
	}, func(err error) {
		d.busy = false
		if err != nil {
			d.err = err.Error()
			return
		}
		u.opening = nil
		switch d.purpose {
		case toView:
			u.s.view = view
			u.settings.shut(u)
			u.page = pageLogs
			u.logs.mode.Selected = 1
			u.say(u.tr.T("backup.opened"), kit.StateGood)
		case toImport:
			u.imported(done)
		case toRestore:
			u.s.view = models.BackupView{}
			u.say(u.tr.T("backup.restored"), kit.StateGood)
		}
		u.historyChanged()
		if u.settings.open {
			u.settings.backups.refresh(u)
		}
	})
}

// imported says what a backup added to the history.
func (u *ui) imported(done models.HistoryCopy) {
	u.say(u.tr.T("backup.imported", "added", u.number(int(done.Added)), "known", u.number(int(done.Read-done.Added))), kit.StateGood)
}

// copied is how far messages copied from a database into another have got.
func copied(c models.HistoryCopy) float64 {
	if c.Total <= 0 {
		return 0
	}
	return math.Min(100, float64(c.Read)/float64(c.Total)*100)
}

// layout draws the dialog, and says whether it was closed.
func (d *backupDialog) layout(gtx C, u *ui) bool {
	f, t, b := &d.f, u.tr.T, d.file
	entered := f.submitted()
	f.off = d.busy
	f.begin()

	about := []string{t("backup.made", "when", cmp.Or(u.when(b.Created), "—"))}
	if b.DestinationName != "" {
		about = append(about, b.DestinationName)
	}
	if b.SizeMB > 0 {
		about = append(about, roundSize(b.SizeMB))
	}
	if b.App != "" {
		about = append(about, t("backup.madeBy", "version", b.App))
	}
	parts := []layout.Widget{column(4, u.th.Code(12, u.th.C.Text, b.Name).Wrapped(2).Layout, u.hint(strings.Join(about, " · ")))}

	ready := true
	switch {
	case b.Lock == "none":
		parts = append(parts, u.hint(t("backup.notEncrypted")))
	default:
		if b.Lock == "both" || b.Lock == "" {
			parts = append(parts, pick(f, u, "with", &d.byKey, []bool{false, true}, []string{t("backup.usePassword"), t("backup.useKey")}, 240))
		}
		if d.byKey {
			ready = d.keyPath != ""
			parts = append(parts, line(8,
				f.small(u, "key", kit.Secondary, t("backup.chooseKey"), d.busy, func() {
					ask(u, func() string {
						p, err := u.app.SelectRecoveryKeyFile()
						if err != nil {
							u.tell(err.Error(), kit.StateBad)
						}
						return p
					}, func(p string) { d.keyPath = cmp.Or(p, d.keyPath) })
				}),
				orNil(d.keyPath != "", u.th.Code(12, u.th.C.Text, t("backup.keyChosen", "name", filepath.Base(d.keyPath))).Layout)))
		} else {
			ready = d.password != ""
			parts = append(parts, f.secret(u, "password", &d.password, t("backup.usePassword")), u.hint(t("backup.passwordHint")))
			if !d.aimed {
				d.aimed = true
				defer func() { gtx.Execute(key.FocusCmd{Tag: &f.fields["password"].ed}) }()
			}
		}
	}
	title, word, kind := "backup.openTitle", "backup.confirmOpen", kit.Primary
	phase, percent := "open", u.s.opened
	switch d.purpose {
	case toRestore:
		title, word, kind = "backup.restoreTitle", "backup.confirmRestore", kit.Danger
		phase, percent = u.s.backup.Phase, u.s.backup.Percent
		warning := t("backup.restoreWarning")
		if d.retention > 0 {
			warning += "\n\n" + t("backup.restoreRetention", "days", d.retention)
		}
		parts = append(parts, u.note(kit.StateWarn, warning))
	case toImport:
		title, word = "backup.importTitle", "backup.confirmImport"
		if u.s.copy.Running && u.s.copy.Kind == "import" {
			phase, percent = "merge", copied(u.s.copy)
		}
		parts = append(parts, u.hint(t("backup.importNote")),
			orNil(d.retention > 0, u.note(kit.StateWarn, t("backup.importRetention", "days", d.retention))))
	}
	parts = append(parts, orNil(d.busy, u.advance(phase, "", percent)), orNil(d.err != "", u.note(kit.StateBad, d.err)))

	closed := false
	run := func() { d.run(u) }
	if entered && ready && !d.busy {
		u.box.post(run)
	}
	return u.modal(gtx, &d.dlg, t(title), 520, &d.list, parts, atRight(line(8,
		f.big(u, "cancel", kit.Ghost, t("backup.cancel"), d.busy, func() { closed = true }),
		f.big(u, "run", kind, t(word), !ready || d.busy, run)))) && !d.busy || closed
}

// backupBanner says the history shows a backup, not the database, for as long
// as one is open (BackupBanner.svelte).
type backupBanner struct {
	f         form
	importing bool
}

func (b *backupBanner) layout(gtx C, u *ui) D {
	v := u.s.view
	if !v.Open {
		return D{}
	}
	f, t := &b.f, u.tr.T
	f.begin()
	fail := func(err error) bool {
		if err != nil {
			u.say(err.Error(), kit.StateBad)
		}
		return err != nil
	}
	merge := f.small(u, "import", kit.Tertiary, t("backup.importView"), u.s.copy.Running, func() {
		b.importing = true
		var done models.HistoryCopy
		u.do(func() (err error) { done, err = u.app.ImportOpenBackup(); return err }, func(err error) {
			b.importing = false
			if !fail(err) {
				u.imported(done)
				u.historyChanged()
			}
		})
	})
	if b.importing {
		merge = u.th.Label(12, u.th.C.TextLight, t("backup.importing", "percent", int(math.Round(copied(u.s.copy))))).Layout
	}
	return u.banner(gtx, "archive", u.th.C.Accent, t("backup.viewing", "when", u.when(v.Created), "count", u.number(int(v.Messages))), "",
		merge,
		f.small(u, "restore", kit.Tertiary, t("backup.restore"), b.importing, func() {
			if v.Ref.Path == "" {
				// At a destination: what opens it is asked for, both ways.
				u.openBackup(models.BackupFile{Name: v.Ref.Name, Destination: v.Ref.Destination, DestinationName: v.Destination, Created: v.Created}, toRestore)
				return
			}
			var file models.BackupFile
			u.do(func() (err error) { file, err = u.app.DescribeBackup(v.Ref.Path); return err }, func(err error) {
				if !fail(err) {
					u.openBackup(file, toRestore)
				}
			})
		}),
		f.small(u, "close", kit.Primary, t("backup.closeView"), b.importing, func() {
			u.do(func() error { u.app.CloseBackup(); return nil }, func(error) {
				u.s.view = models.BackupView{}
				u.historyChanged()
			})
		}))
}
