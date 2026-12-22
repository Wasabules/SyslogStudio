package native

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/sources"

	"gioui.org/io/key"
)

func (a *fakeApp) GetStorageConfig() models.StorageConfig {
	return locked(a, func() models.StorageConfig { return a.storageCfg })
}
func (a *fakeApp) SetStorageConfig(c models.StorageConfig) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.storageCfg = c
	a.storageSaved = append(a.storageSaved, c.RetentionDays)
}
func (a *fakeApp) CompactDatabase() error  { return errors.New("the disk is full") }
func (a *fakeApp) ClearDatabase() error    { a.mu.Lock(); a.dbCleared = true; a.mu.Unlock(); return nil }
func (a *fakeApp) GetCloseAction() string  { return "ask" }
func (a *fakeApp) SetCloseAction(s string) { a.SavePreference("test-close", s) }
func (a *fakeApp) GetUpdateConfig() models.UpdateConfig {
	return models.UpdateConfig{AutoCheck: true, IntervalHours: 24}
}
func (a *fakeApp) CheckForUpdate() (models.UpdateInfo, error) {
	return models.UpdateInfo{}, errors.New("no network")
}
func (a *fakeApp) GetSourceRules() []models.SourceRule {
	return locked(a, func() []models.SourceRule { return slices.Clone(a.sourceRules) })
}
func (a *fakeApp) SaveSourceRule(r models.SourceRule) (models.SourceRule, error) {
	if err := sources.Compile(r); err != nil {
		return r, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if i := slices.IndexFunc(a.sourceRules, func(o models.SourceRule) bool { return o.ID == r.ID }); i >= 0 {
		a.sourceRules[i] = r
		return r, nil
	}
	r.ID = "s" + string(rune('0'+len(a.sourceRules)))
	a.sourceRules = append(a.sourceRules, r)
	return r, nil
}
func (a *fakeApp) DeleteSourceRule(string) {}
func (a *fakeApp) ReorderSourceRules(ids []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	slices.SortFunc(a.sourceRules, func(x, y models.SourceRule) int { return slices.Index(ids, x.ID) - slices.Index(ids, y.ID) })
	return nil
}
func (a *fakeApp) TrySourceRule(r models.SourceRule, s []models.SourceSample) ([]models.SourceTrial, error) {
	return sources.Try(r, s, func(string) string { return "" })
}
func (a *fakeApp) GetSourceTemplates() []models.SourceTemplate {
	return locked(a, func() []models.SourceTemplate { return append(sources.Templates(), a.templates...) })
}
func (a *fakeApp) SaveSourceTemplate(t models.SourceTemplate) (models.SourceTemplate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t.ID = "mine"
	a.templates = append(a.templates, t)
	return t, nil
}
func (a *fakeApp) ReadSourceRulesFile() (sources.RuleFile, error) {
	r := ruleForAddress("10.9.9.1", "")
	return sources.RuleFile{Rules: []models.SourceRule{r}}, nil
}
func (a *fakeApp) GetHistoryReread() models.HistoryReread { return models.HistoryReread{} }
func (a *fakeApp) RereadHistory(o models.RereadOptions) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reread = o
	return nil
}
func (a *fakeApp) GetSourceDevices() []models.SourceDevice {
	return locked(a, func() []models.SourceDevice { return a.devices })
}

func settings(t *testing.T, a *fakeApp, prefs map[string]string, tab string) *window {
	t.Helper()
	w := open(t, a, "en", prefs)
	w.u.speak = func(locale string) (*i18n.Catalog, error) {
		return i18n.Load(os.DirFS("../../frontend/src/lib/i18n"), locale)
	}
	w.u.settings.show(w.u, tabGeneral)
	w.until("the settings", func() bool {
		return w.u.settings.general.loaded && w.u.settings.storage.loaded && w.u.settings.storage.encryption.loaded && w.shows("General")
	})
	w.click(tab)
	w.frame()
	return w
}

// chosen picks an option of a form's list as a click on it does.
func (w *window) chosen(f *form, name string, i int) {
	w.t.Helper()
	if f.picks[name] == nil {
		w.t.Fatalf("no list %s", name)
	}
	f.picks[name].Choose(i)
	w.frame()
	w.frame()
}

func TestTheGeneralSettingsApplyAtOnce(t *testing.T) {
	a := newFakeApp()
	w := settings(t, a, nil, "General")
	f := &w.u.settings.general.f
	w.shot("settings-general")
	w.chosen(f, "zone", 2)
	w.typed(f, "zone.name", "new york")
	w.click("America/New_York")
	if w.u.zoneName != "America/New_York" || w.u.zone.String() != "America/New_York" {
		t.Errorf("the zone is %s, %s", w.u.zoneName, w.u.zone)
	}
	w.until("the zone is kept", func() bool { return a.pref("timezone") == `{"mode":"manual","zone":"America/New_York"}` })
	w.u.settings.lists[tabGeneral].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Check for updates")
	w.until("why it could not look", func() bool { return w.shows("Update check failed: no network") })
	w.click("System notifications for alerts")
	w.chosen(f, "closing", 2)
	w.until("the choices are kept", func() bool { return a.pref("notifications") == "false" && a.pref("test-close") == "quit" })
	w.chosen(f, "language", 1)
	if !w.shows("Réglages") && !w.shows("Paramètres") {
		t.Errorf("still not in French: %q", w.texts())
	}
	w.chosen(f, "theme", 1)
	if w.u.th.C.Dark {
		t.Error("still dark")
	}
	w.until("they are kept", func() bool { return a.pref("locale") == "fr" && a.pref("theme") == "light" })
	w.shot("settings-general-fr")
}

func TestARetentionIsNotKeptWhileItIsTyped(t *testing.T) {
	a := newFakeApp()
	a.storageCfg = models.StorageConfig{Enabled: true, Path: "/data/syslog.db", RetentionDays: 30, EncryptionEnabled: true}
	w := settings(t, a, nil, "Storage")
	p := &w.u.settings.storage
	w.chosen(&p.f, "kept", 7) // Custom…
	ed := &p.f.fields["days"].ed
	w.gtx().Execute(key.FocusCmd{Tag: ed})
	w.frame()
	for _, s := range []string{"1", "18", "180"} {
		ed.SetText(s)
		w.frame()
		w.frame()
	}
	time.Sleep(20 * time.Millisecond)
	if got := locked(a, func() []int { return slices.Clone(a.storageSaved) }); slices.Contains(got, 1) || slices.Contains(got, 18) {
		t.Fatalf("kept %v on the way", got)
	}
	w.gtx().Execute(key.FocusCmd{})
	w.until("180 days are kept", func() bool { return a.GetStorageConfig().RetentionDays == 180 })
	if c := a.GetStorageConfig(); !c.EncryptionEnabled || !c.Enabled {
		t.Errorf("saving lost what the form does not show: %+v", c)
	}

	w.chosen(&p.f, "every", 2)
	w.typed(&p.f, "at", "25:00")
	if p.f.reads() {
		t.Error("25:00 can be saved")
	}
	w.typed(&p.f, "at", "04:30")
	w.chosen(&p.f, "weekday", 3)
	w.until("the schedule is kept", func() bool {
		c := a.GetStorageConfig().Cleanup
		return c.Every == models.CleanupWeekly && c.At == "04:30" && c.Weekday == 3
	})
	w.shot("settings-storage")

	w.u.settings.lists[tabStorage].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Compact Database")
	w.until("why it could not", func() bool { return w.shows("the disk is full") })
	w.click("Clear All Logs")
	w.r.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	w.frame()
	w.frame()
	if w.u.question.do != nil || !w.u.settings.open {
		t.Fatal("Escape closed more, or less, than the question")
	}
	w.click("Clear All Logs")
	w.clickLast("Clear All Logs")
	w.until("the history is cleared", func() bool { return locked(a, func() bool { return a.dbCleared }) })
}

func TestClosingTheSettingsKeepsWhatWasTyped(t *testing.T) {
	a := newFakeApp()
	a.storageCfg = models.StorageConfig{RetentionDays: 45}
	w := settings(t, a, nil, "Storage")
	p := &w.u.settings.storage
	ed := &p.f.fields["days"].ed
	w.gtx().Execute(key.FocusCmd{Tag: ed})
	w.frame()
	ed.SetText("60")
	w.frame()
	w.frame()
	w.click("Close")
	w.until("60 days are kept", func() bool { return a.GetStorageConfig().RetentionDays == 60 && !w.u.settings.open })
}

const cisco = "<189>45: Jan  2 10:00:00: %LINK-3-UPDOWN: Interface up"

func TestADialogIsClosedByItsCross(t *testing.T) {
	w := settings(t, newFakeApp(), nil, "General")
	w.clickAt(1112, 75)
	w.frame()
	if w.u.settings.open {
		t.Error("the settings stay open")
	}
	w.u.rule = editRule(emptyRule(), nil, "", "")
	w.frame()
	w.frame()
	w.clickAt(1042, 75)
	w.frame()
	if w.u.rule != nil {
		t.Error("the rule's editor stays open")
	}
}

func fromDevice(n int) []models.SyslogMessage {
	msgs := messages(0, n)
	for i := range msgs {
		msgs[i].RawMessage, msgs[i].SourceIP, msgs[i].Protocol = cisco, "10.9.9.9", "udp"
	}
	return msgs
}

func TestASourceRuleIsTriedAndSaved(t *testing.T) {
	a := newFakeApp()
	w := openLogs(t, a, nil, fromDevice(5))
	w.u.readDevice(w.u.logs.live.msgs[2])
	w.until("the editor, with its samples", func() bool {
		return w.u.rule != nil && len(w.u.rule.trials) == 5 && w.shows("Read a device’s messages")
	})
	e := w.u.rule
	if e.r.Name != "web-02 (10.9.9.9)" || !slices.Equal(e.r.Match.Sources, []string{"10.9.9.9"}) {
		t.Errorf("a new rule for a device: %+v", e.r)
	}
	at := slices.IndexFunc(a.GetSourceTemplates(), func(x models.SourceTemplate) bool { return x.ID == "camera" })
	w.chosen(&e.f, "template", at+1)
	w.until("it is tried again", func() bool { return e.host == "none" && len(e.trials) > 0 && e.trials[0].After.Hostname == "10.9.9.9" })
	w.typed(&e.f, "pattern", "(")
	w.until("why the pattern does not read", func() bool { return e.problem != "" && len(e.trials) == 5 })
	w.typed(&e.f, "pattern", "UPDOWN")
	w.until("it reads again", func() bool { return e.problem == "" })
	w.shot("rule-top")
	e.list.ScrollTo(100)
	w.frame()
	w.shot("rule-preview")

	w.click("Save as a template…")
	w.typed(&e.naming.f, "name", "Switches")
	w.click("Save")
	w.until("the template is kept", func() bool {
		return len(locked(a, func() []models.SourceTemplate { return a.templates })) == 1 && !e.naming.on
	})
	w.click("Save")
	w.until("the rule is kept", func() bool { return w.u.rule == nil && len(a.GetSourceRules()) == 1 })
	if r := a.GetSourceRules()[0]; !r.NoHostname || r.Match.Pattern != "UPDOWN" || r.LevelFrom != models.LevelFromMessage {
		t.Errorf("saved %+v", r)
	}
	// Asked again, the device opens the rule that reads it.
	w.u.readDevice(w.u.logs.live.msgs[0])
	w.until("its rule", func() bool { return w.u.rule != nil && w.u.rule.r.ID == "s0" })
}

func TestTheRulesAreOrderedTurnedOffAndImported(t *testing.T) {
	a := newFakeApp()
	for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
		if _, err := a.SaveSourceRule(ruleForAddress(ip, "")); err != nil {
			t.Fatal(err)
		}
	}
	w := settings(t, a, nil, "Sources")
	w.until("the rules", func() bool { return w.shows("10.0.0.2") })
	w.u.settings.sources.move(w.u, 1, -1)
	w.until("the second is first", func() bool { return a.GetSourceRules()[0].ID == "s1" })
	w.click("Import…")
	w.until("the file's rule is there, off", func() bool {
		r := a.GetSourceRules()
		return len(r) == 3 && !r[2].Enabled && w.shows("10.9.9.1")
	})
	w.shot("settings-sources")
	p := &w.u.settings.sources
	p.of = "s0"
	w.u.settings.lists[tabSources].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Read again")
	w.until("the history is read again", func() bool {
		o := locked(a, func() models.RereadOptions { return a.reread })
		return slices.Equal(o.Sources, []string{"10.0.0.1"}) && o.Since != ""
	})
	w.u.onEvent("history:reread", models.HistoryReread{Running: true, Total: 100, Read: 40, Changed: 3})
	w.until("how it goes", func() bool { return w.shows("40 of 100 messages gone through · 3 read differently") })
}

func TestTheDevicesSayHowTheyAreRead(t *testing.T) {
	a := newFakeApp()
	now := time.Now()
	a.devices = []models.SourceDevice{
		{Address: "10.0.0.9", Hostname: "sw-core", Hostnames: []string{"sw-core"}, Protocol: "udp", LastSeen: now, Messages: 50, NonStandard: 25, LastRaw: cisco,
			AddressInfo: models.AddressInfo{OnLink: true, MAC: "00:1b:0d:11:22:33", Vendor: "Cisco Systems"}, AlsoAt: []string{"10.0.0.7"}},
		{Address: "10.0.0.10", Hostname: "web-01", Protocol: "tcp", LastSeen: now.Add(-time.Hour * 48), Messages: 900, ReadBy: "Web"},
	}
	a.sourceRules = []models.SourceRule{ruleForAddress("10.0.0.7", "")}
	w := settings(t, a, nil, "Devices")
	w.until("the devices", func() bool { return w.shows("sw-core") && w.shows("50% bend the RFCs") && w.shows("rule: Web") })
	if got := w.u.settings.devices.rows(); got[0].address != "10.0.0.9" {
		t.Errorf("sorted as %v", got)
	}
	w.u.settings.devices.sort = "address"
	if got := w.u.settings.devices.rows(); got[1].address != "10.0.0.10" {
		t.Error("10.0.0.10 is before 10.0.0.9")
	}
	w.shot("settings-devices")
	w.u.settings.devices.needy = true
	w.frame()
	if w.shows("web-01") {
		t.Error("a device that is read well could use a rule")
	}
	w.click("New rule…")
	e := w.u.rule
	if e == nil || e.advice != "no-hostname" || len(e.samples) != 1 || e.samples[0].Raw != cisco {
		t.Fatalf("a rule for the device: %+v", e)
	}
	w.u.rule = nil
	w.u.anonymous = true
	w.frame()
	for _, s := range w.texts() {
		for _, secret := range []string{"sw-core", "10.0.0.9", "10.0.0.7", "11:22:33"} {
			if strings.Contains(s, secret) {
				t.Errorf("anonymous, shows %q", s)
			}
		}
	}
}

func TestADeviceIsNamedAsTheEngineReadsIt(t *testing.T) {
	r := ruleForAddress("10.0.1.0/24, 10.0.2.*", "")
	r.Match.Sources = []string{"10.0.1.0/24", "10.0.2.*"}
	r.Match.MACs = []string{"04-03-12-*", "AABB.CCDD.EEFF"}
	for _, c := range []struct {
		ip, mac string
		is      bool
	}{{"10.0.1.7", "", true}, {"10.0.2.7", "", true}, {"10.0.3.7", "", false}, {"10.0.3.7", "04:03:12:00:00:01", true}, {"10.0.3.7", "aa:bb:cc:dd:ee:ff", true}} {
		if namesDevice(r, c.ip, c.mac) != c.is {
			t.Errorf("%s %s: not %v", c.ip, c.mac, c.is)
		}
	}
	off := r
	off.Enabled, off.ID = false, "off"
	r.ID = "on"
	if got, _ := ruleFor([]models.SourceRule{off, r}, "10.0.1.7", ""); got.ID != "on" {
		t.Error("the rule turned off comes before the one that reads the device")
	}
}

func TestAFormatIsTheOneChosen(t *testing.T) {
	for _, e := range textFormats {
		if got := formatOf(withFormat(models.ImportFormat{Mode: "json", JSONHost: "h"}, e.id)); got.id != e.id {
			t.Errorf("%s is read back as %s", e.id, got.id)
		}
	}
	if formatOf(models.ImportFormat{Mode: "of a later version"}).id != "auto" {
		t.Error("an unknown engine is not automatic")
	}
}

func TestEveryZoneOfferedLoads(t *testing.T) {
	n := 0
	for name := range strings.Lines(zoneNames) {
		n++
		if _, err := time.LoadLocation(strings.TrimSpace(name)); err != nil {
			t.Error(err)
		}
	}
	if n < 400 {
		t.Errorf("only %d zones", n)
	}
}

// Two changes in a row are kept as they were made: the older one arriving
// last would undo the other, and nothing on screen would say so.
func TestChangesAreKeptInTheirOrder(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	for i := range 500 {
		w.u.prefer("order", strconv.Itoa(i))
	}
	last := make(chan string, 1)
	w.u.saves.add(func() { last <- a.pref("order") })
	if got := <-last; got != "499" {
		t.Errorf("the last of 500 was kept as %s", got)
	}
}

// What was read before a change is not shown after it: the change would seem
// undone, and be for good with the next thing saved from there.
func TestAnAnswerFromBeforeAChangeIsAskedAgain(t *testing.T) {
	w := open(t, newFakeApp(), "en", nil)
	kept, asked := 1, 0 // Both only touched in the queue.
	reading, changed := make(chan struct{}), make(chan struct{})
	var shown []int
	read(w.u, func() int {
		v := kept
		if asked++; asked == 1 {
			close(reading)
			<-changed
		}
		return v
	}, func(v int) { shown = append(shown, v) })
	<-reading
	w.u.saves.add(func() { kept = 2 })
	close(changed)
	w.until("an answer", func() bool { return len(shown) > 0 })
	if !slices.Equal(shown, []int{2}) {
		t.Errorf("shown %v", shown)
	}
}
