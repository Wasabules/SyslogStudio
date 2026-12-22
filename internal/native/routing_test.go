package native

import (
	"errors"
	"slices"
	"testing"
	"time"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
)

func (a *fakeApp) GetNotifyRoutes() []notify.Route {
	return locked(a, func() []notify.Route { return a.routes })
}
func (a *fakeApp) GetNotifySinks() []notify.SinkConfig {
	return locked(a, func() []notify.SinkConfig { return a.sinks })
}
func (a *fakeApp) SaveNotifyRoute(r notify.Route) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := notify.ValidateRoute(r); err != nil {
		return err
	}
	if r.ID == "" {
		r.ID = "new"
	}
	a.routes = append(slices.DeleteFunc(slices.Clone(a.routes), func(o notify.Route) bool { return o.ID == r.ID }), r)
	return nil
}
func (a *fakeApp) DeleteNotifyRoute(string) {}
func (a *fakeApp) SaveNotifySink(s notify.SinkConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.Name == "" {
		return errors.New("destination name is required")
	}
	if s.ID == "" {
		s.ID = "sink"
	}
	a.sinks = append(slices.DeleteFunc(slices.Clone(a.sinks), func(o notify.SinkConfig) bool { return o.ID == s.ID }), s)
	return nil
}
func (a *fakeApp) DeleteNotifySink(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sinks = slices.DeleteFunc(slices.Clone(a.sinks), func(o notify.SinkConfig) bool { return o.ID == id })
}
func (a *fakeApp) TestNotifySink(notify.SinkConfig) error { return errors.New("connection refused") }
func (a *fakeApp) GetNotifyLog() []notify.DeliveryEntry   { return nil }
func (a *fakeApp) ClearNotifyLog()                        {}
func (a *fakeApp) GetNotifyStats() notify.Stats {
	return notify.Stats{Matched: 1234, Failed: 2, Tripped: []string{"mail"}}
}
func (a *fakeApp) AreSinkCredentialsUnencrypted() bool { return true }
func (a *fakeApp) SelectCertFile() (string, error)     { return "/etc/ssl/ca.pem", nil }
func (a *fakeApp) GetSimulatorConfig() models.SimulatorConfig {
	return models.SimulatorConfig{Mode: models.SimModeContinuous, Profile: models.SimProfileNormal, Format: "rfc5424", Rate: 10, Count: 1000}
}
func (a *fakeApp) GetSimulatorStatus() models.SimulatorStatus {
	return locked(a, func() models.SimulatorStatus { return a.simulated })
}
func (a *fakeApp) GetScenarioDurationSeconds() int            { return 100 }
func (a *fakeApp) SaveSimulatorConfig(models.SimulatorConfig) {}
func (a *fakeApp) StartSimulator(c models.SimulatorConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(c.Destinations) == 0 {
		return errors.New("no destination")
	}
	a.simulator = c
	a.simulated = models.SimulatorStatus{Running: true, Mode: c.Mode, Sent: 50,
		Destinations: []models.SimulatorDestinationStatus{{ID: c.Destinations[0].ID, Sent: 50, Connected: true}}}
	return nil
}
func (a *fakeApp) StopSimulator() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.simulated = models.SimulatorStatus{}
	return nil
}

func locked[T any](a *fakeApp, get func() T) T {
	a.mu.Lock()
	defer a.mu.Unlock()
	return get()
}

// typed puts a text in a field of a form as somebody types it.
func (w *window) typed(f *form, name, text string) {
	w.t.Helper()
	b := f.fields[name]
	if b == nil {
		w.t.Fatalf("no field %s", name)
	}
	b.ed.SetText(text)
	w.frame()
	w.frame()
}

func TestADestinationIsWrittenAndItsSecretNeverShown(t *testing.T) {
	a := newFakeApp()
	a.sinks = []notify.SinkConfig{{ID: "mail", Name: "Ops", Kind: "email", HasSecret: true, Enabled: true,
		Email: notify.EmailSinkConfig{Host: "smtp.example.com", Port: 587, Username: "ops", Encryption: "starttls", To: []string{"a@example.com"}}}}
	w := open(t, a, "en", nil)
	w.click("ROUTING")
	w.until("the destinations", func() bool {
		return w.shows("smtp.example.com:587") && w.shows("cut off") && w.shows("credential on file")
	})
	w.shot("routing")

	w.click("+ Syslog")
	e := w.u.routing.sink
	w.typed(&e.f, "name", "Central")
	w.typed(&e.f, "host", "2001:db8::9")
	w.typed(&e.f, "port", "0")
	if e.f.reads() {
		t.Error("port 0 can be saved")
	}
	w.typed(&e.f, "port", "6514")
	e.f.picks["protocol"].Choose(2)
	w.frame()
	w.frame()
	e.f.picks["mutual"].Choose(1)
	w.frame()
	w.frame()
	w.typed(&e.f, "cert", "/c.pem")
	w.shot("routing-sink")
	if s := e.written().Syslog; s.Address != "[2001:db8::9]:6514" || s.ClientCertFile != "/c.pem" {
		t.Errorf("written %+v", s)
	}
	e.f.picks["mutual"].Choose(0)
	w.frame()
	w.frame()
	w.click("Save")
	w.until("it is listed", func() bool { return w.u.routing.sink == nil && w.shows("tls://[2001:db8::9]:6514") })
	if s := a.GetNotifySinks()[1].Syslog; s.ClientCertFile != "" || s.Facility != 16 || !s.PreserveOrigin {
		t.Errorf("saved %+v", s)
	}

	// The credential on file is said to be, and left alone.
	w.u.routing.sink = editSink(a.GetNotifySinks()[0])
	w.frame()
	e = w.u.routing.sink
	if got := e.written(); got.Secret != "" || got.Email.Username != "ops" || !e.signsIn {
		t.Errorf("read back as %+v", got)
	}
	w.shot("routing-email")
	w.click("Send test")
	w.until("why the test failed", func() bool { return w.shows("connection refused") })
}

func TestARuleIsWritten(t *testing.T) {
	a := newFakeApp()
	a.sinks = []notify.SinkConfig{{ID: "one", Name: "One", Kind: "syslog"}, {ID: "two", Name: "Two", Kind: "webhook"}}
	least := 0
	a.routes = []notify.Route{{ID: "r", Name: "Urgent", Enabled: true, Priority: 20, SinkIDs: []string{"two", "gone"},
		Match: notify.RouteMatch{MinSeverity: &least, Window: &notify.Window{Start: "22:00", End: "06:00"}}}}
	w := open(t, a, "en", nil)
	w.click("ROUTING")
	w.until("the rule", func() bool { return w.shows("Two, gone") })
	w.click("+ Add rule")
	if w.u.routing.route.r.Priority != 20 {
		t.Errorf("a new rule has priority %d", w.u.routing.route.r.Priority)
	}
	w.u.routing.route = editRoute(a.GetNotifyRoutes()[0])
	w.frame()
	w.frame()
	e := w.u.routing.route
	w.typed(&e.f, "hosts", "web-*, , db")
	if e.f.fields["hosts"].ed.Text() != "web-*, , db" {
		t.Error("what is being typed was rewritten")
	}
	e.f.picks["most"].Choose(5)
	w.clickLast("One")
	w.shot("routing-rule")
	w.click("Save")
	w.until("it is saved", func() bool { return w.u.routing.route == nil })
	r := a.GetNotifyRoutes()[0]
	if r.Match.MinSeverity == nil || *r.Match.MinSeverity != 0 || r.Match.MaxSeverity == nil || *r.Match.MaxSeverity != 4 ||
		!slices.Equal(r.Match.Hostnames, []string{"web-*", "db"}) || !slices.Equal(r.SinkIDs, []string{"one", "two"}) || r.Match.Window == nil {
		t.Errorf("saved %+v", r)
	}
}

func TestTheSimulatorRunsAndStops(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	w.click("SIMULATOR")
	w.until("its configuration", func() bool { return w.u.simulator.loaded })
	w.frame()
	run := func(label string) { w.clickLast(label) }
	run("Start")
	w.until("why not", func() bool { return w.shows("no destination") })
	w.click("+ Add destination")
	f := &w.u.simulator.f
	w.typed(f, "rate", "250")
	w.typed(f, "duration", "10")
	run("Start")
	w.until("it runs", func() bool { return w.u.simulator.status.Running })
	if c := a.simulator; c.Rate != 250 || c.Destinations[0].Port != 1514 || c.DurationSeconds != 10 {
		t.Errorf("started with %+v", c)
	}
	w.u.onEvent("syslog:simulatorStatus", models.SimulatorStatus{Running: true, Mode: models.SimModeContinuous, Sent: 1000, ElapsedMs: 4000,
		Destinations: []models.SimulatorDestinationStatus{{ID: a.simulator.Destinations[0].ID, Sent: 1000, Failed: 3, LastError: "connection refused"}}})
	w.until("its progress", func() bool { return w.shows("1,000 · 3 ✕") && w.shows("connection refused") })
	if share, ok := w.u.simulator.progress(); !ok || share != 0.4 {
		t.Errorf("progress %v %v", share, ok)
	}
	w.shot("simulator")
	w.click("LOGS")
	w.click("SIMULATOR")
	if w.u.simulator.rate != 250 {
		t.Error("leaving the page lost what was written")
	}
	w.click("Stop")
	w.until("it stops", func() bool { return !w.u.simulator.status.Running })
}

func TestADeliveryIsListedAsItIsMade(t *testing.T) {
	w := open(t, newFakeApp(), "en", nil)
	w.click("ROUTING")
	w.u.onEvent("syslog:delivery", notify.DeliveryEntry{Time: time.Now(), SinkName: "Central", Target: "udp://10.0.0.9:514", Error: "no route to host"})
	w.until("the delivery", func() bool { return w.shows("no route to host") && w.shows("Central") })
}

// A list read while something arrives shows it once, whichever came first.
func TestWhatArrivesDuringAReadIsShownOnce(t *testing.T) {
	key := func(s string) string { return s }
	if got := joined([]string{"a", "b"}, []string{"b", "c"}, key); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("got %q", got)
	}
	if got := joined(nil, []string{"c"}, key); !slices.Equal(got, []string{"c"}) {
		t.Errorf("got %q", got)
	}
}
