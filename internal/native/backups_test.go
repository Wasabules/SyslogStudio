package native

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"SyslogStudio/internal/importer"
	"SyslogStudio/internal/models"

	"gioui.org/io/key"
)

// keeping is what a fakeApp knows of backups, the service, files and updates.
type keeping struct {
	cfg      models.BackupConfig
	refuse   error
	listing  models.BackupListing
	status   models.BackupStatus
	view     models.BackupView
	checks   []models.BackupDestinationCheck // answered in turn
	tested   []models.BackupDestination
	copy     models.HistoryCopy
	service  models.SystemServiceInfo
	did      []string
	formats  []models.ImportFormat
	imported []models.ImportFormat
}

func (a *fakeApp) done(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keep.did = append(a.keep.did, s)
}
func (a *fakeApp) did(s string) bool {
	return locked(a, func() bool { return slices.Contains(a.keep.did, s) })
}
func (a *fakeApp) GetBackupConfig() models.BackupConfig {
	return locked(a, func() models.BackupConfig { return a.keep.cfg })
}
func (a *fakeApp) SetBackupConfig(c models.BackupConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keep.refuse == nil {
		a.keep.cfg = c
	}
	return a.keep.refuse
}
func (a *fakeApp) GetBackupStatus() models.BackupStatus { return a.keep.status }
func (a *fakeApp) GetBackupView() models.BackupView     { return a.keep.view }
func (a *fakeApp) ListBackups() models.BackupListing    { return a.keep.listing }
func (a *fakeApp) BackupNow() error                     { a.done("backup"); return nil }
func (a *fakeApp) SelectBackupDir() (string, error)     { return "/mnt/nas", nil }
func (a *fakeApp) SelectBackupFile() (string, error)    { return "/mnt/x.slbk", nil }
func (a *fakeApp) DescribeBackup(p string) (models.BackupFile, error) {
	return models.BackupFile{Name: "x.slbk", Path: p, Lock: "password", Created: "2026-12-20T03:00:00Z"}, nil
}
func (a *fakeApp) open(what string, r models.BackupRef, password, key string) error {
	a.done(what + " " + r.Destination + r.Name + r.Path + " " + password + key)
	if password == "wrong" {
		return errors.New("wrong password")
	}
	return nil
}
func (a *fakeApp) OpenBackup(r models.BackupRef, password, key string) (models.BackupView, error) {
	return models.BackupView{Open: true, Ref: r, Created: "2026-12-20T03:00:00Z", Messages: 1200}, a.open("view", r, password, key)
}
func (a *fakeApp) CloseBackup() { a.done("close") }
func (a *fakeApp) ImportBackup(r models.BackupRef, password, key string) (models.HistoryCopy, error) {
	return models.HistoryCopy{Read: 10, Added: 4}, a.open("import", r, password, key)
}
func (a *fakeApp) ImportOpenBackup() (models.HistoryCopy, error) {
	a.done("importOpen")
	return models.HistoryCopy{Read: 3, Added: 3}, nil
}
func (a *fakeApp) RestoreBackupFile(r models.BackupRef, password, key string) error {
	return a.open("restore", r, password, key)
}
func (a *fakeApp) SaveBackupDestinationForm(d models.BackupDestination, key string) (models.BackupDestination, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if i := slices.IndexFunc(a.keep.cfg.Destinations, func(o models.BackupDestination) bool { return o.ID == d.ID }); i >= 0 {
		a.keep.cfg.Destinations = slices.Clone(a.keep.cfg.Destinations)
		a.keep.cfg.Destinations[i] = d
		return d, nil
	}
	d.ID = "new"
	a.keep.cfg.Destinations = append(slices.Clone(a.keep.cfg.Destinations), d)
	return d, nil
}
func (a *fakeApp) TestBackupDestinationForm(d models.BackupDestination, key string) models.BackupDestinationCheck {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keep.tested = append(a.keep.tested, d)
	c := a.keep.checks[0]
	a.keep.checks = a.keep.checks[1:]
	return c
}
func (a *fakeApp) DeleteBackupDestination(id string) error { a.done("delete " + id); return nil }

func (a *fakeApp) GetBackgroundSettings() models.BackgroundSettings {
	return models.BackgroundSettings{LaunchAtLoginSupported: true, TrayAvailable: true}
}
func (a *fakeApp) SetLaunchAtLogin(on bool) error { a.done("login"); return nil }
func (a *fakeApp) SetAutoStartListeners(on bool)  { a.done("autostart") }
func (a *fakeApp) GetListenOnStart() bool         { return true }
func (a *fakeApp) SetListenOnStart(bool)          { a.done("listenOnStart") }
func (a *fakeApp) GetSystemService() models.SystemServiceInfo {
	return locked(a, func() models.SystemServiceInfo { return a.keep.service })
}
func (a *fakeApp) InstallSystemService(sealed, bring bool) error {
	a.done("install" + either(sealed, " sealed", "") + either(bring, " bring", ""))
	return nil
}
func (a *fakeApp) UninstallSystemService(purge, back bool, password string) error {
	a.done("uninstall" + either(purge, " purge", "") + either(back, " back", "") + " " + password)
	if password == "wrong" {
		return errors.New("incorrect password")
	}
	return nil
}
func (a *fakeApp) StartSystemService() error          { a.done("start"); return nil }
func (a *fakeApp) StopSystemService() error           { a.done("stop"); return nil }
func (a *fakeApp) AllowServiceAccess() error          { a.done("allow"); return nil }
func (a *fakeApp) GetHistoryCopy() models.HistoryCopy { return a.keep.copy }

func (a *fakeApp) SelectLogFile() (string, error) { return "/var/log/app.log", nil }
func (a *fakeApp) GetImportFormat() models.ImportFormat {
	return models.ImportFormat{Mode: models.ImportAuto, JoinContinuations: true}
}
func (a *fakeApp) PreviewLogFile(path string, f models.ImportFormat) (importer.Preview, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keep.formats = append(a.keep.formats, f)
	if f.Mode == models.ImportCustom && f.Pattern == "" {
		return importer.Preview{}, errors.New("a pattern is needed")
	}
	r := importer.Result{File: "app.log", Imported: 200, TimeDetected: 180, LevelDetected: 150, Unmatched: 3,
		BySeverity: map[string]int{"Error": 12, "Info": 188}, Detected: "json", DetectedMode: models.ImportJSON}
	return importer.Preview{Result: r, Messages: messages(0, 12)}, nil
}
func (a *fakeApp) ImportLogFile(path string, persist bool, f models.ImportFormat) (importer.Result, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keep.imported = append(a.keep.imported, f)
	return importer.Result{File: "app.log", Imported: 200}, nil
}
func (a *fakeApp) DownloadAndApplyUpdate() error { a.done("update"); return errors.New("no room") }
func (a *fakeApp) SkipUpdateVersion(v string)    { a.done("skip " + v) }

func withBackups() *fakeApp {
	a := newFakeApp()
	a.keep.cfg = models.BackupConfig{Destinations: []models.BackupDestination{
		{ID: "d1", Name: "Second disk", Kind: "folder", Path: "/mnt/disk", Enabled: true, Keep: 7},
		{ID: "d2", Name: "NAS", Kind: "sftp", Host: "nas.example.lan", Port: 2222, User: "backup", Path: "logs", Enabled: true, HasSecret: true, HostKey: "SHA256:old"},
	}}
	a.keep.status = models.BackupStatus{Lock: "both", Next: "2026-12-23T03:00:00Z", Destinations: []models.BackupDestinationStatus{
		{ID: "d1", Name: "Second disk", LastAt: "2026-12-22T03:00:00Z", LastSizeMB: 12.5, LastTookMs: 2300},
		{ID: "d2", Name: "NAS", LastAt: "2026-12-20T03:00:00Z", LastError: "connection refused", LastFailAt: "2026-12-22T03:00:00Z"}}}
	a.keep.listing = models.BackupListing{Files: []models.BackupFile{
		{Name: "a.slbk", Destination: "d1", DestinationName: "Second disk", SizeMB: 12.5, Created: "2026-12-22T03:00:00Z", Lock: "both", App: "v1.2.3"},
		{Name: "before.slbk", Path: "/data/before.slbk", SizeMB: 3, Created: "2026-12-01T03:00:00Z", Lock: "none", SafetyCopy: true},
	}, Problems: []models.BackupProblem{{Destination: "d2", Name: "NAS", Error: "connection refused"}}}
	return a
}

func TestTheBackupsAreScheduledAndListed(t *testing.T) {
	a := withBackups()
	w := settings(t, a, nil, "Backups")
	p := &w.u.settings.backups
	w.until("the backups", func() bool {
		return p.loaded && len(p.listing.Files) == 2 && w.shows("sftp://backup@nas.example.lan:2222/logs")
	})
	if !w.shows("connection refused") || !w.shows("12 MB, in 2.3 s") {
		t.Errorf("the destinations say %q", w.texts())
	}
	w.shot("backups")
	w.click("Back up automatically")
	w.until("scheduled", func() bool {
		c := a.GetBackupConfig()
		return c.Enabled && c.Schedule.Every == "daily" && c.Schedule.At == "03:00"
	})
	a.mu.Lock()
	a.keep.refuse = errors.New("no such account")
	a.mu.Unlock()
	w.click("Back up automatically")
	w.until("a refusal is said, and undone", func() bool { return p.err == "no such account" && p.cfg.Enabled })

	w.u.onEvent("backup:status", models.BackupStatus{Running: true, Phase: "upload", Target: "NAS", Percent: 40})
	w.until("how it goes", func() bool { return w.shows("Sending to NAS…") })
	w.u.onEvent("backup:status", models.BackupStatus{Destinations: a.keep.status.Destinations})
	w.until("what failed", func() bool { return w.shows("Backup to NAS failed: connection refused") })
}

func TestABackupIsOpenedInTheHistory(t *testing.T) {
	a := withBackups()
	a.storageCfg.RetentionDays = 30
	w := settings(t, a, nil, "Backups")
	w.until("the backups", func() bool { return len(w.u.settings.backups.listing.Files) == 2 })
	w.u.openBackup(a.keep.listing.Files[0], toView)
	w.frame()
	w.typed(&w.u.opening.f, "password", "wrong")
	w.clickLast("Open")
	w.until("why not", func() bool { return w.shows("wrong password") && !w.u.opening.busy })
	w.typed(&w.u.opening.f, "password", "right")
	w.r.Queue(key.Event{Name: key.NameReturn, State: key.Press})
	w.shot("backup-open")
	w.clickLast("Open")
	w.until("the history shows it", func() bool {
		return w.u.opening == nil && !w.u.settings.open && w.u.logs.historyShown() && w.shows("Reading a backup made 2026-12-20") && w.shows("1,200 messages")
	})
	if !a.did("view d1a.slbk right") {
		t.Errorf("did %q", a.keep.did)
	}
	w.shot("backup-banner")
	w.click("Import into the history")
	w.until("imported", func() bool { return a.did("importOpen") && w.shows("3 messages added") })
	w.click("Restore…")
	w.until("what restoring does", func() bool { return w.shows("The database will be replaced") && w.shows("Messages older than 30 days") })
	w.shot("backup-restore")
	w.typed(&w.u.opening.f, "password", "right")
	w.click("Replace the database")
	w.until("restored", func() bool { return a.did("restore d1a.slbk right") && !w.shows("Reading a backup") })
}

func TestAServerIsTrustedBeforeItIsSaved(t *testing.T) {
	a := withBackups()
	a.keep.checks = []models.BackupDestinationCheck{
		{Unknown: true, Fingerprint: "SHA256:abc"}, {Error: "permission denied"}, {OK: true}}
	w := settings(t, a, nil, "Backups")
	w.until("the backups", func() bool { return w.u.settings.backups.loaded })
	w.click("Add a destination…")
	e := w.u.destination
	w.chosen(&e.f, "kind", 1)
	w.typed(&e.f, "host", "box.example.lan")
	w.typed(&e.f, "user", "me")
	w.typed(&e.f, "secret", "pw")
	w.click("Save")
	w.until("the fingerprint", func() bool { return w.shows("SHA256:abc") && w.shows("First connection") })
	w.shot("destination")
	w.click("Trust and save")
	w.until("the sign-in is checked", func() bool { return w.shows("permission denied") && w.u.destination != nil })
	w.typed(&e.f, "secret", "better")
	if w.shows("permission denied") {
		t.Error("the answer of another password stays")
	}
	w.click("Save")
	w.until("saved", func() bool { return w.u.destination == nil && len(a.GetBackupConfig().Destinations) == 3 })
	if d := a.keep.cfg.Destinations[2]; d.HostKey != "SHA256:abc" || d.Secret != "better" || d.Keep != 7 || d.Host != "box.example.lan" {
		t.Errorf("saved %+v", d)
	}

	// FTP needs a word from whoever sends a password in the clear.
	w.click("Add a destination…")
	e = w.u.destination
	w.chosen(&e.f, "kind", 3)
	w.typed(&e.f, "host", "old.example.lan")
	w.click("Save")
	if e.busy || len(a.keep.tested) != 3 {
		t.Error("a password goes in the clear without a word")
	}
}

func service(state, link, reason string) *fakeApp {
	a := newFakeApp()
	a.sec.link = models.ServiceLink{Mode: link, Installed: true, State: state, Reason: reason}
	a.keep.service = models.SystemServiceInfo{Supported: true, Platform: "linux", Installed: true, State: state, CanInstall: true, ExecutableMatches: true, DataDir: "/var/lib/syslogstudio",
		Host: &models.HostStatus{Messages: 1234, Listeners: []models.HostListener{{Protocol: "udp", Port: 514, Running: true}},
			Inbox: &models.InboxStatus{Sealed: true, Batches: 12, Bytes: 900 << 20, Quota: 1 << 30}}}
	return a
}

func TestTheServiceIsSaidAndRun(t *testing.T) {
	a := service("stopped", "local", "stopped")
	w := open(t, a, "en", nil)
	w.until("it is stopped", func() bool { return w.shows("service is stopped") })
	w.click("Start the service")
	w.until("started", func() bool { return a.did("start") })
	a.mu.Lock()
	a.sec.link, a.keep.service.State = models.ServiceLink{Mode: "service", Installed: true}, "running"
	a.mu.Unlock()
	w.u.onEvent("backend:changed")
	w.until("the window drives it", func() bool { return w.shows("This window drives the SyslogStudio system service (UDP 514).") })
	w.click("Settings")
	w.until("its state", func() bool {
		return w.shows("Listening on UDP 514") && w.shows("1,234 messages received") && w.shows("12 batches waiting (900 of 1,024 MB)") && w.shows("systemd starts")
	})
	w.shot("service")
	w.u.settings.lists[tabBackground].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Uninstall…")
	w.until("the dialog", func() bool { return w.u.installing != nil })
	w.typed(&w.u.installing.f, "password", "") // Its database is not encrypted.
}

func TestTheServiceIsInstalled(t *testing.T) {
	a := service("", "local", "")
	a.keep.service.Installed, a.sec.link.Installed, a.sec.encrypted = false, false, true
	w := settings(t, a, nil, "Background")
	w.until("what it is", func() bool { return w.shows("Not installed") })
	w.u.settings.lists[tabBackground].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Install the service…")
	w.until("what will happen", func() bool { return w.u.installing != nil && w.shows("polkit") })
	w.shot("service-install")
	d := w.u.installing
	w.chosen(&d.f, "seal", 1)
	w.click("Install")
	if a.did("install") || w.u.installing == nil {
		t.Fatal("installed in the clear without a word")
	}
	d.list.ScrollTo(100)
	w.frame()
	w.frame()
	w.click("I understand that the service's database is not encrypted")
	w.click("Install")
	w.until("installed", func() bool { return a.did("install") && w.u.installing == nil && w.shows("installed and running") })
}

func TestTheServiceIsRemovedWithItsMessagesBroughtBack(t *testing.T) {
	a := service("running", "service", "")
	a.sec.own.Encrypted = true
	w := settings(t, a, nil, "Background")
	w.until("the service", func() bool { return w.u.driving() })
	w.u.askUninstall()
	w.until("the dialog", func() bool { return w.u.installing != nil })
	d := w.u.installing
	if !d.ownEncrypted {
		t.Fatal("shown before it is known whether a password is needed")
	}
	w.typed(&d.f, "password", "wrong")
	w.click("Uninstall")
	w.until("why not", func() bool { return w.shows("incorrect password") && !d.busy })
	w.typed(&d.f, "password", "right")
	w.click("Uninstall")
	w.until("removed", func() bool { return a.did("uninstall back right") && w.u.installing == nil })
}

func TestAFileIsSampledThenImported(t *testing.T) {
	a := newFakeApp()
	w := openLogs(t, a, nil, messages(0, 3))
	w.u.logs.setFrozen(true)
	w.click("Import")
	w.click("Choose a file…")
	d := w.u.importing
	w.until("the sample", func() bool {
		return d.preview != nil && w.shows("JSON, one object per line (selected automatically)") && w.shows("Error 12")
	})
	if f := a.keep.formats; len(f) != 2 || f[1].Mode != models.ImportJSON {
		t.Errorf("sampled as %+v", f)
	}
	w.shot("import")
	w.click("Format — JSON, one object per line")
	w.frame()
	w.chosen(&d.f, "format", slices.IndexFunc(textFormats, func(e textFormat) bool { return e.id == "custom" }))
	w.until("a pattern is asked for", func() bool { return d.problem == "a pattern is needed" && d.preview != nil })
	d.list.ScrollTo(6)
	w.frame()
	w.typed(&d.f, "format.pattern", "(?P<msg>.*)")
	w.until("it reads again", func() bool { return d.problem == "" })
	w.clickLast("Import") // The first is the page's, behind the dialog.
	w.until("imported", func() bool {
		return w.u.importing == nil && w.shows("Imported 200 messages from app.log") && !w.u.logs.frozen
	})
	if f := a.keep.imported; len(f) != 1 || f[0].Pattern != "(?P<msg>.*)" || !f[0].JoinContinuations {
		t.Errorf("imported as %+v", f)
	}
}

func TestANewerVersionIsOffered(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	b := &w.u.updates
	info := models.UpdateInfo{HasUpdate: true, LatestVersion: "v9.0.0", ReleaseNotes: "Everything is new.", CanSelfApply: true}
	b.found(info, "v9.0.0")
	w.frame()
	if w.shows("v9.0.0") {
		t.Error("a version skipped is offered")
	}
	b.found(info, "")
	w.frame()
	w.click("Release notes")
	if !w.says("Everything is new.") {
		t.Error("no notes")
	}
	w.shot("update")
	w.click("Install & restart")
	w.until("why not", func() bool { return w.shows("no room") && !b.busy })
	w.u.onEvent("update:progress", 40)
	w.click("Skip this version")
	w.until("skipped", func() bool { return a.did("skip v9.0.0") && !w.shows("v9.0.0") && b.progress == 40 })
}

// says is shows for a text laid out word by word, as Markdown is.
func (w *window) says(s string) bool { return strings.Contains(strings.Join(w.texts(), " "), s) }

// The notes are read as they are written, and to their end.
func TestTheNotesOfAnUpdateAreRead(t *testing.T) {
	notes, err := os.ReadFile("../../.github/release-notes/v1.12.0.md")
	if err != nil {
		t.Fatal(err)
	}
	w := open(t, newFakeApp(), "en", nil)
	b := &w.u.updates
	b.found(models.UpdateInfo{HasUpdate: true, LatestVersion: "v1.12.0", ReleaseNotes: string(notes)}, "")
	w.frame()
	w.click("Release notes")
	w.frame()
	w.shot("update-notes")
	if !w.says("What's new in v1.12.0") || w.shows("##") || w.shows("**") {
		t.Errorf("the notes: %q", w.texts())
	}
	b.list.ScrollTo(len(b.read) - 1)
	w.frame()
	if !w.says("Full changelog") {
		t.Error("the end cannot be reached")
	}
}

func TestWhenALastBackupFailed(t *testing.T) {
	at, later := "2026-12-20T03:00:00Z", "2026-12-21T03:00:00Z"
	for _, c := range []struct {
		d    models.BackupDestinationStatus
		want bool
	}{
		{models.BackupDestinationStatus{LastAt: at}, false},
		{models.BackupDestinationStatus{LastError: "x", LastFailAt: at}, true},
		{models.BackupDestinationStatus{LastError: "x", LastFailAt: at, LastAt: later}, false},
		{models.BackupDestinationStatus{LastError: "x", LastFailAt: later, LastAt: at}, true},
	} {
		if failed(c.d) != c.want {
			t.Errorf("%+v: not %v", c.d, c.want)
		}
	}
}
