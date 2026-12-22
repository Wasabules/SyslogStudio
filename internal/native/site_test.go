package native

import (
	"bytes"
	"encoding/json"
	"image"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/agentcli"
	"SyslogStudio/internal/assistant"
	"SyslogStudio/internal/importer"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
)

// fixtures is the evening the site tells, written out of
// frontend/screenshots/fixtures.js by tools/screenshots.mjs: the demo and the
// pictures show the same one.
type fixtures struct {
	Messages        []models.SyslogMessage
	Stats           models.ServerStats
	Status          models.ServerStatus
	Rules           []models.AlertRule
	Alerts          []models.AlertEvent
	Sinks           []notify.SinkConfig
	Routes          []notify.Route
	Deliveries      []notify.DeliveryEntry
	Delivered       notify.Stats
	Storage         models.StorageStats
	StorageConfig   models.StorageConfig
	Simulator       models.SimulatorConfig
	Interfaces      []models.NetworkInterface
	ImportFile      string
	Import          importer.Preview
	BackupConfig    models.BackupConfig
	BackupStatus    models.BackupStatus
	Backups         models.BackupListing
	RecoveryKey     models.RecoveryKeyInfo
	Background      models.BackgroundSettings
	Service         models.SystemServiceInfo
	ServiceLink     models.ServiceLink
	SourceDevices   []models.SourceDevice
	SourceRules     []models.SourceRule
	SourceTemplates []models.SourceTemplate
}

// siteApp answers with the fixtures.
type siteApp struct {
	*fakeApp
	f fixtures
}

func (a siteApp) GetStats() models.ServerStats                    { return a.f.Stats }
func (a siteApp) GetStorageStats() models.StorageStats            { return a.f.Storage }
func (a siteApp) GetNetworkInterfaces() []models.NetworkInterface { return a.f.Interfaces }
func (a siteApp) GetAlertHistory() []models.AlertEvent            { return a.f.Alerts }
func (a siteApp) GetNotifyLog() []notify.DeliveryEntry            { return a.f.Deliveries }
func (a siteApp) GetNotifyStats() notify.Stats                    { return a.f.Delivered }
func (a siteApp) AreSinkCredentialsUnencrypted() bool             { return false }
func (a siteApp) GetSimulatorConfig() models.SimulatorConfig      { return a.f.Simulator }
func (a siteApp) GetBackgroundSettings() models.BackgroundSettings {
	return a.f.Background
}
func (a siteApp) LookupAddress(address string) models.AddressInfo {
	for _, d := range a.f.SourceDevices {
		if d.Address == address {
			return models.AddressInfo{OnLink: d.OnLink, MAC: d.MAC, Vendor: d.Vendor}
		}
	}
	return models.AddressInfo{}
}
func (a siteApp) SelectLogFile() (string, error) {
	return "/var/log/collector/" + a.f.ImportFile, nil
}
func (a siteApp) PreviewLogFile(string, models.ImportFormat) (importer.Preview, error) {
	return a.f.Import, nil
}

// TestSitePictures writes the site's pictures: each scene in both themes, in
// the directory SYSLOGSTUDIO_SITE names, from the fixtures in its
// fixtures.json. tools/screenshots.mjs runs it.
func TestSitePictures(t *testing.T) {
	dir := os.Getenv("SYSLOGSTUDIO_SITE")
	if dir == "" {
		t.Skip("SYSLOGSTUDIO_SITE names no directory")
	}
	t.Setenv("SYSLOGSTUDIO_SHOTS", dir)
	raw, err := os.ReadFile(dir + "/fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	// A field the application does not know is a fixture left behind by it,
	// and a picture with a hole.
	var f fixtures
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}

	openSettings := func(w *window, tab string, ready func() bool) {
		w.u.settings.show(w.u, tabGeneral)
		w.until("the settings", func() bool {
			return w.u.settings.general.loaded && w.u.settings.storage.loaded && w.u.settings.storage.encryption.loaded
		})
		w.click(tab)
		w.until(tab, ready)
	}
	importing := func(w *window) *importDialog {
		w.click("Import")
		w.click("Choose a file…")
		d := w.u.importing
		w.until("the sample", func() bool { return d.preview != nil && w.shows("Critical 1") })
		return d
	}
	for _, c := range []struct {
		name  string
		prefs map[string]string
		set   func(*siteApp)
		// then reaches the page, and fails if it does not show what its
		// picture is of: an empty list would ship and nobody would notice.
		then func(*window)
	}{
		{name: "live"},
		{name: "message-detail", then: func(w *window) {
			p := &w.u.logs
			i := slices.IndexFunc(p.rows, func(r logRow) bool { return r.msg != nil && strings.HasPrefix(r.msg.Message, "Out of memory") })
			p.table.Select(p.rows[i].msg.ID)
			p.side.msg = p.rows[i].msg
			w.until("the detail", func() bool { return w.shows("Raw") })
		}},
		{name: "anonymous", prefs: map[string]string{"anonymous": "true"}, then: func(w *window) {
			if w.shows("vpn-gw-01") {
				w.t.Error("anonymous, a host is named")
			}
		}},
		{name: "dashboard", then: func(w *window) {
			w.click("STATS")
			w.until("the figures", func() bool { return w.shows("vpn-gw-01") })
		}},
		{name: "alerts", then: func(w *window) {
			w.click("ALERTS")
			w.until("the rules and the history", func() bool { return w.shows("Port flapping") && w.shows("Out of memory: Killed") })
		}},
		{name: "routing", then: func(w *window) {
			w.click("ROUTING")
			w.until("the destinations", func() bool { return w.shows("SIEM collector") && w.shows("Critical to the on-call") })
		}},
		{name: "simulator", then: func(w *window) {
			w.click("SIMULATOR")
			w.until("the destinations", func() bool { return len(w.u.simulator.cfg.Destinations) == 2 })
		}},
		{name: "import", then: func(w *window) { importing(w) }},
		{name: "import-format", then: func(w *window) {
			d := importing(w)
			for _, s := range w.texts() {
				if strings.HasPrefix(s, "Format — ") {
					w.click(s)
				}
			}
			w.frame()
			w.chosen(&d.f, "format", slices.IndexFunc(textFormats, func(e textFormat) bool { return e.id == "custom" }))
			w.frame()
			w.typed(&d.f, "format.pattern", `^(?P<time>\S+ \S+)\s+(?P<level>\w+)\s+(?P<msg>.*)$`)
			w.until("the pattern", func() bool { return d.preview != nil })
		}},
		{name: "backups", then: func(w *window) {
			openSettings(w, "Backups", func() bool { return w.shows("Office NAS") && w.shows("sftp://") })
		}},
		{name: "background", set: func(a *siteApp) {
			a.sec.link, a.keep.service = a.f.ServiceLink, a.f.Service
		}, then: func(w *window) {
			w.until("the service", func() bool { return w.u.driving() })
			openSettings(w, "Background", func() bool { return w.shows("Listening on") })
		}},
		{name: "assistant", then: conversation(f)},
	} {
		for _, theme := range []string{"dark", "light"} {
			t.Run(c.name+"-"+theme, func(t *testing.T) {
				a := siteApp{fakeApp: newFakeApp(), f: f}
				a.status, a.held, a.stored = f.Status, f.Messages, f.Messages
				a.rules, a.sinks, a.routes = slices.Clone(f.Rules), f.Sinks, f.Routes
				a.storageCfg, a.sec.key = f.StorageConfig, f.RecoveryKey
				a.keep.cfg, a.keep.status, a.keep.listing = f.BackupConfig, f.BackupStatus, f.Backups
				a.devices, a.sourceRules, a.templates = f.SourceDevices, f.SourceRules, f.SourceTemplates
				if c.set != nil {
					c.set(&a)
				}
				prefs := map[string]string{"theme": theme, "timezone": `{"mode":"utc"}`}
				for k, v := range c.prefs {
					prefs[k] = v
				}
				w := open(t, a, "en", prefs)
				// The size of a laptop's screen, twice as dense for those that
				// are. The page draws the title bar around the picture.
				w.scale, w.size, w.u.deco = 2, image.Pt(2880, 1800), nil
				agents := newFakeAgents()
				agents.st.Enabled = true
				agents.programs = []agentcli.Program{
					{ID: agentcli.ClaudeCode, Name: "Claude Code", Version: "2.1.355", State: agentcli.Connected, CanRemove: true},
					{ID: "claude-desktop", Name: "Claude Desktop", State: agentcli.Absent, CanRemove: true},
				}
				w.u.agents, w.u.version = agents, os.Getenv("SYSLOGSTUDIO_SITE_VERSION")
				w.rows(len(f.Messages))
				if c.then != nil {
					c.then(w)
				}
				w.shot(c.name + "-" + theme)
			})
		}
	}
}

// conversation is a question to the assistant, the answer the evening calls
// for, and a rule it prepares. The answer is written here: it is an example,
// and the page says so.
func conversation(f fixtures) func(*window) {
	const pattern = "Out of memory"
	matched := 0
	for _, m := range f.Messages {
		if strings.Contains(m.Message, pattern) {
			matched++
		}
	}
	return func(w *window) {
		a, p := w.u.agents.(*fakeAgents), &w.u.assist
		a.plan = &agent.Proposal{
			About: agent.About{Name: "VPN gateway out of memory", Summary: "Says when vpn-gw-01 kills a process for lack of memory."},
			Tried: true, Looked: len(f.Messages), Matched: matched,
			Alert: &models.AlertRule{Name: "VPN gateway out of memory", Enabled: true, Pattern: pattern, MinSeverity: 3, Hostname: "vpn-gw-01", Cooldown: 300},
		}
		w.until("the agent found", func() bool { return p.found })
		w.u.toggleAssistant()
		w.u.askAssistant("What needs my attention tonight?")
		w.until("the session", func() bool { return p.session != nil })
		for _, e := range []assistant.Event{
			{Kind: assistant.Call, ID: "1", Tool: "log_count", Input: `{"by":"hostname","severity":"error"}`},
			{Kind: assistant.CallDone, ID: "1"},
			{Kind: assistant.Call, ID: "2", Tool: "log_search", Input: `{"host":"vpn-gw-01","from":"1h"}`},
			{Kind: assistant.CallDone, ID: "2"},
			{Kind: assistant.Text, Text: "**The VPN gateway first.** `vpn-gw-01` lost its hardware encryption, then ran out of memory at 21:32. It is back since 21:37, but nothing says why the hardware failed.\n\n" +
				"Two smaller things:\n\n- **SSH guesses** on `jump-01` from `203.0.113.44`, already banned.\n- **A flapping port** on `sw-access-03`, recovered at 21:39.\n\nThis would warn you next time:"},
			{Kind: assistant.Call, ID: "3", Tool: agent.ToolProposeAlert, Input: `{"name":"VPN gateway out of memory"}`},
			{Kind: assistant.CallDone, ID: "3"},
			{Kind: assistant.Done},
		} {
			a.says(e)
		}
		var offer *proposal
		w.until("the rule", func() bool {
			for _, e := range p.entries {
				offer = e.offer
			}
			return offer != nil && w.shows("New alert rule")
		})
		offer.armed = time.Time{} // Its button can be pressed, as a moment later.
	}
}

var _ source = siteApp{}
