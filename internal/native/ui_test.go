package native

import (
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/gpu/headless"
	"gioui.org/io/input"
	"gioui.org/io/pointer"
	"gioui.org/io/semantic"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/notify"
	"SyslogStudio/internal/search"
)

// *app.App is what the window runs on.
var _ source = (*app.App)(nil)

// fakeApp is an application that answers what the test says, and records what
// it was asked to do.
type fakeApp struct {
	mu       sync.Mutex
	conflict string
	locked   bool
	status   models.ServerStatus
	startErr error
	started  []models.ServerConfig
	stopped  int
	prefs    map[string]string

	// source is nil: what a test does not answer for, it must not be asked.
	source

	held, stored []models.SyslogMessage
	cleared      int
	queries      []models.QueryOptions
	exports      []exportAsked
	rules        []models.AlertRule
	routes       []notify.Route
	sinks        []notify.SinkConfig
	simulator    models.SimulatorConfig
	simulated    models.SimulatorStatus
	stats        models.ServerStats
	storageCfg   models.StorageConfig
	storageSaved []int
	dbCleared    bool
	sourceRules  []models.SourceRule
	templates    []models.SourceTemplate
	devices      []models.SourceDevice
	reread       models.RereadOptions
	sec          secrets
	keep         keeping
	last         ending
	window       app.InterfaceChoice
	restarted    int
}

func newFakeApp() *fakeApp {
	return &fakeApp{prefs: map[string]string{}, window: app.InterfaceChoice{Window: "native", Running: "native", Webview: true, Welcomed: true, Report: "https://example.com/report"}, status: models.ServerStatus{Config: models.ServerConfig{
		UDPEnabled: true, UDPPort: 514, TCPPort: 1514, TLSPort: 6514, MaxConnsPerIP: 128,
		CertFile: "/etc/cert.pem", AllowedSources: []string{"10.0.0.0/8"},
	}}}
}

func (a *fakeApp) GetDataDirConflict() string { return a.conflict }
func (a *fakeApp) IsEncryptionLocked() bool   { return a.locked }
func (a *fakeApp) GetServerStatus() models.ServerStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}
func (a *fakeApp) GetStats() models.ServerStats {
	if a.stats.TotalMessages > 0 {
		return a.stats
	}
	return models.ServerStats{MessagesPerSec: 2.5}
}
func (a *fakeApp) GetStorageStats() models.StorageStats {
	return models.StorageStats{MessageCount: 12345, DatabaseSizeMB: 3.25}
}
func (a *fakeApp) IsStorageReady() bool { return true }
func (a *fakeApp) GetNetworkInterfaces() []models.NetworkInterface {
	return []models.NetworkInterface{{Name: "eth0", IP: "192.0.2.10"}, {Name: "lo", IP: "127.0.0.1"}}
}
func (a *fakeApp) StartServer(c models.ServerConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = append(a.started, c)
	if a.startErr != nil {
		return a.startErr
	}
	a.status = models.ServerStatus{Running: true, UDPRunning: c.UDPEnabled, TCPRunning: c.TCPEnabled, Config: c}
	return nil
}
func (a *fakeApp) StopServer() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped++
	a.status.Running, a.status.UDPRunning, a.status.TCPRunning = false, false, false
	return nil
}
func (a *fakeApp) SavePreference(key, value string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prefs[key] = value
	return nil
}

func (a *fakeApp) GetMessages(models.FilterCriteria) []models.SyslogMessage {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held
}
func (a *fakeApp) ClearMessages() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleared++
}
func (a *fakeApp) QueryMessages(q models.QueryOptions) models.PagedResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queries = append(a.queries, q)
	f := search.CompileFilter(q.Filter)
	var kept []models.SyslogMessage
	for _, m := range a.stored {
		if f.Match(m) {
			kept = append(kept, m)
		}
	}
	from := min(len(kept), (q.Page-1)*q.PageSize)
	return models.PagedResult{Messages: kept[from:min(len(kept), from+q.PageSize)], Total: len(kept), Page: q.Page, PageSize: q.PageSize}
}
func (a *fakeApp) QueryMessageGroups(filter models.FilterCriteria, field string) []models.GroupSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []models.GroupSummary
	for _, g := range search.Groups(pointers(a.stored), field) {
		out = append(out, models.GroupSummary{Key: g.Key, Count: len(g.Messages)})
	}
	return out
}
func (a *fakeApp) LookupAddress(string) models.AddressInfo {
	return models.AddressInfo{OnLink: true, MAC: "00:11:22:33:44:55", Vendor: "Example"}
}
func (a *fakeApp) ExportLogs(filter models.FilterCriteria, format, timezone string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.exports = append(a.exports, exportAsked{filter: filter, format: format, zone: timezone})
	return "/tmp/out." + format, nil
}
func (a *fakeApp) ExportMessages(msgs []models.SyslogMessage, format, timezone string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.exports = append(a.exports, exportAsked{msgs: msgs, format: format, zone: timezone})
	return "/tmp/out." + format, nil
}

type exportAsked struct {
	filter       models.FilterCriteria
	msgs         []models.SyslogMessage
	format, zone string
}

func (a *fakeApp) pref(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.prefs[key]
}

// window drives a ui through Gio's router, with no window and no GPU.
type window struct {
	t     testing.TB
	u     *ui
	r     input.Router
	ops   op.Ops
	size  image.Point
	wakes chan struct{}
	scale float32
}

func open(t testing.TB, src source, locale string, prefs map[string]string) *window {
	t.Helper()
	tr, err := i18n.Load(os.DirFS(filepath.Join("..", "..", "frontend", "src", "lib", "i18n")), locale)
	if err != nil {
		t.Fatal(err)
	}
	w := &window{t: t, size: image.Pt(1280, 800), scale: 1, wakes: make(chan struct{}, 1)}
	w.u = newUI(src, tr, prefs, "v0.0.0", func() {
		select {
		case w.wakes <- struct{}{}:
		default:
		}
	})
	w.u.deco = new(widget.Decorations)
	w.u.reload(false)
	w.frame()
	return w
}

func (w *window) gtx() layout.Context {
	return layout.Context{
		Ops: &w.ops, Source: w.r.Source(), Now: time.Now(),
		Metric:      unit.Metric{PxPerDp: w.scale, PxPerSp: w.scale},
		Constraints: layout.Exact(w.size),
	}
}

func (w *window) frame() {
	w.ops.Reset()
	w.u.layout(w.gtx())
	w.r.Frame(&w.ops)
}

// until draws frames as the application wakes the window, until ok.
func (w *window) until(what string, ok func() bool) {
	w.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		w.frame()
		if ok() {
			return
		}
		select {
		case <-w.wakes:
		case <-time.After(5 * time.Millisecond):
		case <-deadline:
			w.t.Fatalf("still not: %s", what)
		}
	}
}

// texts is every text on screen.
func (w *window) texts() []string {
	var out []string
	var walk func(input.SemanticNode)
	walk = func(n input.SemanticNode) {
		if n.Desc.Label != "" {
			out = append(out, n.Desc.Label)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(w.r.AppendSemantics(nil)[0])
	return out
}

func (w *window) shows(s string) bool {
	return slices.ContainsFunc(w.texts(), func(l string) bool { return strings.Contains(l, s) })
}

// click presses what carries the text given.
func (w *window) click(label string) {
	w.t.Helper()
	w.clickOne(label, false)
}

// clickLast clicks the last of the buttons that say the same: a page's rather
// than the header's, a dialog's rather than the page's.
func (w *window) clickLast(label string) {
	w.t.Helper()
	w.clickOne(label, true)
}

func (w *window) clickOne(label string, last bool) {
	w.t.Helper()
	var at *image.Rectangle
	var walk func(n input.SemanticNode, button *image.Rectangle)
	walk = func(n input.SemanticNode, button *image.Rectangle) {
		if n.Desc.Class == semantic.Button || n.Desc.Gestures&input.ClickGesture != 0 {
			b := n.Desc.Bounds
			button = &b
		}
		if n.Desc.Label == label && button != nil && (at == nil || last) {
			at = button
		}
		for _, c := range n.Children {
			walk(c, button)
		}
	}
	walk(w.r.AppendSemantics(nil)[0], nil)
	if at == nil {
		w.t.Fatalf("no button says %q; on screen: %q", label, w.texts())
	}
	w.clickAt((at.Min.X+at.Max.X)/2, (at.Min.Y+at.Max.Y)/2)
}

func (w *window) clickAt(x, y int) {
	p := f32.Pt(float32(x), float32(y))
	for _, k := range []pointer.Kind{pointer.Press, pointer.Release} {
		w.r.Queue(pointer.Event{Kind: k, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: p})
	}
	w.frame()
	w.frame()
}

func TestStartingAndStoppingTheServer(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	if !w.shows("Stopped") || w.shows("UDP:514") {
		t.Fatalf("a stopped server shows %q", w.texts())
	}
	w.u.server.udp.port.SetText("5514")
	w.u.server.sources.SetText(" 192.0.2.1 , ,10.1.0.0/16")
	w.click("Start")
	w.until("the server runs", func() bool { return w.shows("UDP:5514") })
	got := a.started[0]
	if got.UDPPort != 5514 || !slices.Equal(got.AllowedSources, []string{"192.0.2.1", "10.1.0.0/16"}) {
		t.Errorf("started with %+v", got)
	}
	// The certificate is not chosen in these controls, and must not be lost
	// by pressing Start in them.
	if got.CertFile != "/etc/cert.pem" {
		t.Errorf("the certificate became %q", got.CertFile)
	}
	if !w.shows("2.5 msg/s") {
		t.Errorf("a running server shows %q", w.texts())
	}
	w.click("Stop")
	w.until("the server stopped", func() bool { return w.shows("Stopped") })
	if a.stopped != 1 {
		t.Errorf("stopped %d times", a.stopped)
	}
}

// A port refused leaves what was typed, to be corrected, and says why.
func TestAStartThatFails(t *testing.T) {
	a := newFakeApp()
	a.startErr = errors.New("port in use")
	w := open(t, a, "en", nil)
	w.u.server.udp.port.SetText("5514")
	w.click("Start")
	w.until("the error is said", func() bool { return w.shows("port in use") })
	if got := w.u.server.udp.port.Text(); got != "5514" {
		t.Errorf("the port typed became %q", got)
	}
}

func TestAPortThatIsNotOneStartsNothing(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	for _, port := range []string{"", "0", "70000"} {
		w.u.server.udp.port.SetText(port)
		w.click("Start")
		if w.u.server.asking || len(a.started) != 0 {
			t.Fatalf("started on the port %q", port)
		}
		if !w.shows("UDP: a number from 1 to 65535") {
			t.Fatalf("with the port %q, the button does nothing and does not say why", port)
		}
	}
	// Of a protocol that is off, it does not matter.
	w.u.server.udp.port.SetText("514")
	w.u.server.tcp.port.SetText("")
	w.click("Start")
	w.until("the server runs", func() bool { return w.shows("UDP:514") })
	if a.started[0].TCPPort != 1514 {
		t.Errorf("the port of a protocol that is off became %d", a.started[0].TCPPort)
	}
}

// A service of a version before the limit says 0, which is its default: the
// server starts all the same.
func TestAConfigWithNoConnectionLimitStarts(t *testing.T) {
	a := newFakeApp()
	a.status.Config.MaxConnsPerIP = 0
	w := open(t, a, "en", nil)
	w.click("Start")
	w.until("the server runs", func() bool { return w.shows("UDP:514") })
	if got := a.started[0].MaxConnsPerIP; got != models.DefaultMaxConnsPerIP {
		t.Errorf("started with a limit of %d", got)
	}
}

// The state is repeated while someone types: it must not undo the typing.
func TestAStatusDoesNotUndoWhatIsTyped(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	w.u.server.udp.port.SetText("5514")
	w.u.server.bind.Selected = 1
	w.u.onEvent("syslog:status", a.GetServerStatus())
	w.frame()
	if got := w.u.server.udp.port.Text(); got != "5514" {
		t.Errorf("the port typed became %q", got)
	}
	if c, _ := w.u.config(); c.BindAddress != "192.0.2.10" {
		t.Errorf("the address chosen became %q", c.BindAddress)
	}
}

// An address the machine has no more is still the one chosen.
func TestAnAddressThatIsGoneIsStillOffered(t *testing.T) {
	a := newFakeApp()
	a.status.Config.BindAddress = "198.51.100.7"
	w := open(t, a, "en", nil)
	if c, _ := w.u.config(); c.BindAddress != "198.51.100.7" || !w.shows("198.51.100.7") {
		t.Errorf("the address is %q", c.BindAddress)
	}
}

// The window's own engine hands over values, the system service JSON.
func TestEventsAreReadFromTheEngineAndFromTheService(t *testing.T) {
	st := models.ServerStatus{Running: true, UDPRunning: true, Config: models.ServerConfig{UDPPort: 7000, MaxConnsPerIP: 1}}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]interface{}{"value": st, "pointer": &st, "JSON": json.RawMessage(raw)} {
		w := open(t, newFakeApp(), "en", nil)
		w.u.onEvent("syslog:status", data)
		w.frame()
		if !w.shows("UDP:7000") {
			t.Errorf("a status given as a %s shows %q", name, w.texts())
		}
	}
	// What cannot be read changes nothing.
	w := open(t, newFakeApp(), "en", nil)
	w.u.onEvent("syslog:status")
	w.u.onEvent("syslog:status", 3)
	w.u.onEvent("syslog:status", json.RawMessage("{"))
	w.frame()
	if !w.shows("Stopped") {
		t.Errorf("shows %q", w.texts())
	}
}

func TestThePreferencesAreReadAndKept(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "fr", map[string]string{"theme": "light", "anonymous": "true"})
	if w.u.th.C.Dark || !w.u.anonymous || !w.shows("JOURNAUX") {
		t.Fatalf("dark %v, anonymous %v, %q", w.u.th.C.Dark, w.u.anonymous, w.texts())
	}
	w.click(w.u.tr.T("anonymous.showReal"))
	w.until("the choice is kept", func() bool { return a.pref("anonymous") == "false" })
	w.u.setDark(true)
	w.until("the theme is kept", func() bool { return a.pref("theme") == "dark" })
}

func TestEachPageIsReachedFromTheSidebar(t *testing.T) {
	w := open(t, newFakeApp(), "en", nil)
	for i, p := range pages {
		w.click(strings.ToUpper(w.u.tr.T(p.key)))
		if w.u.page != i {
			t.Errorf("%s opened page %d", p.key, w.u.page)
		}
	}
}

func TestAConflictOrALockStandsInForTheApplication(t *testing.T) {
	for _, c := range []struct {
		set  func(*fakeApp)
		want string
	}{
		{func(a *fakeApp) { a.conflict = "held by process 42" }, "held by process 42"},
		{func(a *fakeApp) { a.locked = true }, "The log database is encrypted"},
	} {
		a := newFakeApp()
		c.set(a)
		w := open(t, a, "en", nil)
		if !w.shows(c.want) || w.shows("Start") {
			t.Errorf("shows %q, want %q and no controls", w.texts(), c.want)
		}
	}
}

// Every text this window asks for exists, in every language it offers.
func TestEveryTextExists(t *testing.T) {
	for _, l := range i18n.Supported {
		w := open(t, newFakeApp(), l, map[string]string{"anonymous": "true"})
		for i := range pages {
			w.u.page = i
			w.frame()
			for _, s := range w.texts() {
				if strings.Contains(s, "native.") || strings.Contains(s, "nav.") || strings.Contains(s, "server.") || strings.Contains(s, "statusBar.") {
					t.Errorf("%s: %q is a key, not a text", l, s)
				}
			}
		}
	}
}

// "ENCAMINHAMENTO" is no "STATS": in every language the sidebar holds its names
// whole, without taking the page's room.
func TestTheSidebarHoldsItsNamesInEveryLanguage(t *testing.T) {
	for _, l := range i18n.Supported {
		w := open(t, newFakeApp(), l, nil)
		w.ops.Reset()
		gtx := layout.Context{Ops: &w.ops, Metric: unit.Metric{PxPerDp: 1, PxPerSp: 1}, Constraints: layout.Exact(w.size)}
		width := w.u.sidebarWidth(gtx)
		if width < 56 || width > 120 {
			t.Errorf("%s: the sidebar is %d wide", l, width)
		}
		for _, p := range pages {
			if got := w.u.navName(gtx, w.u.th.C.Text, w.u.tr.T(p.key)).Size.X; got > width-2*navMargin {
				t.Errorf("%s: %q is %d wide in a sidebar of %d", l, w.u.tr.T(p.key), got, width)
			}
		}
	}
}

func TestSizesAreWrittenAsTheWebviewWritesThem(t *testing.T) {
	for mb, want := range map[float64]string{0: "< 0.01 MB", 0.5: "512 KB", 3.25: "3.2 MB", 2048: "2.00 GB"} {
		if got := sizeText(mb); got != want {
			t.Errorf("%v MB: %q, want %q", mb, got, want)
		}
	}
}

// TestDraw writes what the window looks like, for a person to look at: PNG
// files in the directory SYSLOGSTUDIO_SHOTS names.
func TestDraw(t *testing.T) {
	dir := os.Getenv("SYSLOGSTUDIO_SHOTS")
	if dir == "" {
		t.Skip("SYSLOGSTUDIO_SHOTS names no directory")
	}
	running := func(a *fakeApp) {
		a.held = messages(0, 200)
		a.status.Running, a.status.UDPRunning, a.status.TCPRunning = true, true, true
	}
	for _, c := range []struct {
		name, locale string
		size         image.Point
		prefs        map[string]string
		set          func(*fakeApp)
		then         func(*window)
	}{
		{"dark", "en", image.Pt(1280, 800), nil, running, nil},
		{"light-fr", "fr", image.Pt(1280, 800), map[string]string{"theme": "light", "anonymous": "true"}, running, func(w *window) {
			w.u.logs.side.msg = w.u.logs.rows[150].msg
			w.u.logs.goTo(150)
		}},
		{"narrow-de", "de", image.Pt(900, 600), nil, running, func(w *window) { w.u.logs.goTo(150) }},
		{"empty", "fr", image.Pt(1280, 800), nil, func(*fakeApp) {}, nil},
		{"groups", "en", image.Pt(1280, 800), nil, running, func(w *window) {
			p := &w.u.logs
			p.groupBy.Choose(1)
			p.open["Error"] = true
			w.rows(8)
			p.open = map[string]bool{"Error": true}
			p.reshow()
			w.frame()
			w.click("Severity")
		}},
		{"history", "fr", image.Pt(1280, 800), map[string]string{"theme": "light"}, func(a *fakeApp) {
			running(a)
			a.stored = messages(0, 450)
		}, func(w *window) {
			p := &w.u.logs
			w.click("Historique")
			w.rows(200)
			p.table.Select("m3", "m4", "m5")
			w.frame()
			p.menus.openRow(w.u, p.rows[4].msg, colHostname)
		}},
		{"saved", "en", image.Pt(1280, 800), nil, running, func(w *window) {
			b := &w.u.logs.bar
			b.saved = []savedFilter{{ID: "a", Name: "Errors on the web"}, {ID: "b", Name: "Firewall"}}
			b.put(&w.u.logs, models.FilterCriteria{Search: "(", SearchMode: search.ModeRegex})
			b.naming = true
		}},
		{"calendar", "fr", image.Pt(1280, 800), nil, running, func(w *window) {
			w.u.logs.bar.to.SetText("2026-12-24 18:30")
			w.frame()
			w.openDate(true)
		}},
		{"calendar-narrow", "ja", image.Pt(900, 600), map[string]string{"theme": "light"}, running, func(w *window) { w.openDate(true) }},
		{"pt", "pt", image.Pt(1280, 800), nil, running, nil},
		{"ja", "ja", image.Pt(1280, 800), nil, func(a *fakeApp) { a.locked = true }, nil},
	} {
		a := newFakeApp()
		c.set(a)
		w := open(t, a, c.locale, c.prefs)
		w.size = c.size
		w.frame()
		if !a.locked {
			w.rows(len(a.held))
		}
		if c.then != nil {
			c.then(w)
		}
		for range 3 {
			w.frame()
			time.Sleep(20 * time.Millisecond)
		}
		w.shot(c.name)
	}
}

// shot writes what the window shows, when asked for (SYSLOGSTUDIO_SHOTS).
func (w *window) shot(name string) {
	w.t.Helper()
	dir := os.Getenv("SYSLOGSTUDIO_SHOTS")
	if dir == "" {
		return
	}
	for range 3 {
		w.frame()
		time.Sleep(20 * time.Millisecond)
	}
	gpu, err := headless.NewWindow(w.size.X, w.size.Y)
	if err != nil {
		w.t.Fatal(err)
	}
	defer gpu.Release()
	img := image.NewRGBA(image.Rectangle{Max: w.size})
	if err := errors.Join(gpu.Frame(&w.ops), gpu.Screenshot(img)); err != nil {
		w.t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		w.t.Fatal(err)
	}
	if err := errors.Join(png.Encode(f, img), f.Close()); err != nil {
		w.t.Fatal(err)
	}
}
