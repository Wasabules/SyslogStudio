package native

import (
	"slices"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/models"
)

func (a *fakeApp) GetAlertRules() []models.AlertRule {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.rules)
}
func (a *fakeApp) AddAlertRule(r models.AlertRule) models.AlertRule {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.ID = "r" + string(rune('0'+len(a.rules)))
	a.rules = append(a.rules, r)
	return r
}
func (a *fakeApp) UpdateAlertRule(r models.AlertRule) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.rules, func(o models.AlertRule) bool { return o.ID == r.ID })
	if i >= 0 {
		a.rules[i] = r
	}
	return i >= 0
}
func (a *fakeApp) DeleteAlertRule(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.rules)
	a.rules = slices.DeleteFunc(a.rules, func(o models.AlertRule) bool { return o.ID == id })
	return len(a.rules) < n
}
func (a *fakeApp) GetAlertHistory() []models.AlertEvent { return nil }
func (a *fakeApp) ClearAlertHistory()                   {}

func TestStatisticsShowWhatIsCounted(t *testing.T) {
	a := newFakeApp()
	a.stats = models.ServerStats{TotalMessages: 1234567, MessagesPerSec: 42.25, BufferUsed: 7500, BufferMax: 10000,
		MessagesByLevel: map[string]int64{"Error": 1200, "Info": 90000, "Debug": 3},
		TopSources:      []models.SourceCount{{Hostname: "web-01", Count: 812}, {Hostname: "db-01", Count: 40}}}
	w := open(t, a, "en", nil)
	w.click("STATS")
	for _, s := range []string{"1,234,567", "42.2", "75% of 10,000", "Error", "90,000", "web-01"} {
		if !w.shows(s) {
			t.Errorf("does not show %s: %q", s, w.texts())
		}
	}
	if w.shows("Warning") {
		t.Error("shows a severity no message had")
	}
	w.shot("stats")
	w.u.anonymous = true
	w.frame()
	if w.shows("web-01") {
		t.Error("anonymous, a source is named")
	}
}

func TestAnAlertRuleIsWrittenChangedAndRemoved(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	w.click("ALERTS")
	w.click("+ Add Rule")
	f := &w.u.alerts.form
	f.name.SetText("Disk")
	f.pattern.SetText("disk (full")
	w.click(".*")
	if _, ok := w.u.alerts.written(); ok {
		t.Error("an expression that does not compile can be saved")
	}
	f.pattern.SetText("disk.*full")
	f.severity.Choose(4)
	w.frame()
	w.shot("alerts-form")
	w.click("Save")
	w.until("the rule is listed", func() bool { return w.shows("/./ disk.*full") && w.shows("≤ Error") && !f.open })
	if r := a.GetAlertRules()[0]; r.MinSeverity != 3 || !r.UseRegex || !r.Enabled || r.Cooldown != 60 {
		t.Errorf("saved %+v", r)
	}

	w.click("Disable")
	w.until("it is off", func() bool { return !a.GetAlertRules()[0].Enabled })
	w.click("Edit")
	f.name.SetText("Disks")
	w.frame()
	w.click("Save")
	w.until("it is renamed", func() bool { return w.shows("Disks") })
	if a.GetAlertRules()[0].Enabled {
		t.Error("changing its name switched it on")
	}

	w.u.onEvent("syslog:alerts", []models.AlertEvent{{RuleName: "Disks", Message: "disk is full\non web-01", Severity: "Error", Hostname: "web-01", Timestamp: noon}})
	w.until("the alert", func() bool { return w.shows("disk is full on web-01") })
	w.shot("alerts")
	w.u.anonymous = true
	w.frame()
	if w.shows("web-01") {
		t.Errorf("anonymous, an alert names its host: %q", w.texts())
	}
}

func TestAMessageSketchesAnAlertRule(t *testing.T) {
	w := openLogs(t, newFakeApp(), nil, messages(0, 3))
	p := &w.u.logs
	p.menus.openRow(w.u, p.rows[1].msg, colMessage)
	for _, act := range p.menus.acts(p) {
		if act.item.Label == "Create an alert from this line…" || strings.HasPrefix(act.item.Label, w.u.tr.T("log.createAlert")) {
			act.do(w.gtx())
		}
	}
	w.frame()
	time.Sleep(10 * time.Millisecond)
	w.frame()
	r, ok := w.u.alerts.written()
	if w.u.page != pageAlerts || !ok || r.Name != "sshd on web-01" || r.Pattern != "Failed password for root from 10.9.9.9" || r.MinSeverity != 1 || r.Hostname != "web-01" {
		t.Errorf("sketched %+v", r)
	}
}
