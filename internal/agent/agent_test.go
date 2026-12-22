package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/engine"
	"SyslogStudio/internal/localctl"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
	"SyslogStudio/internal/storage"
)

type silent struct{}

func (silent) Emit(string, ...interface{}) {}

// with is an engine's history, and what a test puts in the place of the rest.
type with struct {
	*engine.Engine
	devices []models.SourceDevice
	sinks   []notify.SinkConfig
	log     []notify.DeliveryEntry
	locked  bool
}

func (w *with) GetSourceDevices() []models.SourceDevice { return w.devices }
func (w *with) GetNotifySinks() []notify.SinkConfig     { return w.sinks }
func (w *with) GetNotifyLog() []notify.DeliveryEntry    { return w.log }
func (w *with) IsEncryptionLocked() bool                { return w.locked }

type bench struct {
	*Answerer
	t   *testing.T
	src *with
}

// newBench is an answerer over a history of messages, its access on.
func newBench(t *testing.T, msgs ...models.SyslogMessage) *bench {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(storage.NewConfigStoreAt(dir))
	if err := eng.Open(silent{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	for until := time.Now().Add(20 * time.Second); !eng.IsStorageReady(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the history did not open")
		}
	}
	for i := range msgs {
		m := &msgs[i]
		m.ReceivedAt, m.SeverityLabel, m.FacilityLabel = m.Timestamp, models.SeverityToLabel(m.Severity), "local0"
		if m.RawMessage == "" {
			m.RawMessage = "<134>" + m.Hostname + " " + m.Message
		}
		m.ID = "m" + string(rune('A'+i))
	}
	if err := eng.ImportMessages(msgs, true); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(20 * time.Second); eng.QueryMessages(models.QueryOptions{Page: 1, PageSize: 1}).Total < len(msgs); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the messages were not written")
		}
	}
	src := &with{Engine: eng}
	b := &bench{t: t, src: src, Answerer: &Answerer{Dir: dir, Version: "test", Source: func() (Source, func(), error) { return src, func() {}, nil }}}
	b.allow(Access{Enabled: true})
	return b
}

func (b *bench) allow(to Access) {
	b.t.Helper()
	if err := Change(b.Dir, func(a *Access) { *a = to }); err != nil {
		b.t.Fatal(err)
	}
}

// ask is a tool's answer as the agent has it, and what refused it.
func (b *bench) ask(tool, input string) (string, string) {
	got := b.Answer(context.Background(), Request{Protocol: Protocol, Client: "test-agent 7", Tool: tool, Input: json.RawMessage(input)})
	return string(got.Output), got.Error
}

func must[T any](b *bench, tool, input string) T {
	b.t.Helper()
	out, refused := b.ask(tool, input)
	if refused != "" {
		b.t.Fatalf("%s %s: %s", tool, input, refused)
	}
	var v T
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		b.t.Fatal(err)
	}
	return v
}

func message(ago time.Duration, severity models.Severity, host, app, source, text string) models.SyslogMessage {
	return models.SyslogMessage{Timestamp: time.Now().Add(-ago), Severity: severity, Hostname: host, AppName: app, SourceIP: source, Message: text, Protocol: "UDP"}
}

func someMessages() []models.SyslogMessage {
	return []models.SyslogMessage{
		message(5*time.Minute, 3, "core-sw", "ospf", "10.20.0.1", "neighbor 10.20.0.9 went down"),
		message(10*time.Minute, 6, "web-02", "sshd", "10.20.4.12", "Accepted publickey for deploy from 10.20.9.3"),
		message(170*time.Minute, 4, "core-sw", "link", "10.20.0.1", "port 14 went down"),
		message(50*time.Hour, 0, "apc-60", "snmpd", "10.20.0.60", "battery empty"),
	}
}

func TestNothingIsAnsweredUntilThePersonAllowsIt(t *testing.T) {
	b := newBench(t, someMessages()...)
	if err := os.Remove(filepath.Join(b.Dir, FileName)); err != nil {
		t.Fatal(err)
	}
	for tool := range tools {
		if out, refused := b.ask(tool, `{"by":"host","from":"1h"}`); out != "" || refused != ErrOff.Error() {
			t.Errorf("%s with no access given: %q, %q", tool, out, refused)
		}
	}
	// A damaged file is no permission either.
	if err := os.WriteFile(filepath.Join(b.Dir, FileName), []byte(`{"enabled": true`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, refused := b.ask(ToolStatus, ""); out != "" || !strings.Contains(refused, "nothing is allowed") {
		t.Errorf("a damaged access: %q, %q", out, refused)
	}
	b.allow(Access{Enabled: true})
	if _, refused := b.ask(ToolStatus, ""); refused != "" {
		t.Error("allowed, and refused:", refused)
	}
	b.allow(Access{})
	if _, refused := b.ask(ToolStatus, ""); refused != ErrOff.Error() {
		t.Error("taken back, the access still holds")
	}
	calls, err := Recent(b.Dir, 100)
	if err != nil || len(calls) != len(tools)+3 || calls[0].Outcome != Refused || calls[1].Outcome != Answered || calls[0].Client != "test-agent 7" {
		t.Errorf("the record: %+v, %v", calls, err)
	}
}

func TestACallThatCannotBeRecordedIsNotAnswered(t *testing.T) {
	b := newBench(t, someMessages()...)
	if err := os.Mkdir(filepath.Join(b.Dir, LogName), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, refused := b.ask(ToolSearch, "{}"); out != "" || !strings.Contains(refused, "could not record") {
		t.Errorf("%q, %q", out, refused)
	}
}

func TestTheFilterKeepsWhatItSays(t *testing.T) {
	b := newBench(t, someMessages()...)
	for _, c := range []struct {
		input string
		want  string // The messages' hosts and applications, in order.
	}{
		{`{}`, "core-sw/ospf web-02/sshd core-sw/link apc-60/snmpd"},
		{`{"oldestFirst":true,"limit":1}`, "apc-60/snmpd"},
		{`{"limit":2,"page":2}`, "core-sw/link apc-60/snmpd"},
		{`{"query":"went down"}`, "core-sw/ospf core-sw/link"},
		{`{"query":"\"port 14\""}`, "core-sw/link"},
		{`{"query":"battery OR port","mode":"fts"}`, "core-sw/link apc-60/snmpd"},
		{`{"query":"port \\d+","mode":"regex"}`, "core-sw/link"},
		{`{"severity":"Error"}`, "core-sw/ospf apc-60/snmpd"},
		{`{"host":"web"}`, "web-02/sshd"},
		{`{"app":"link"}`, "core-sw/link"},
		{`{"source":"10.20.4.0/24"}`, "web-02/sshd"},
		{`{"from":"1h"}`, "core-sw/ospf web-02/sshd"},
		{`{"from":"2d","to":"2h"}`, "core-sw/link"},
		{`{"from":"` + time.Now().Add(-7*time.Minute).UTC().Format(time.RFC3339) + `"}`, "core-sw/ospf"},
	} {
		var got []string
		for _, m := range must[Messages](b, ToolSearch, c.input).Messages {
			got = append(got, m.Host+"/"+m.App)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, want %s", c.input, got, c.want)
		}
	}
	if p := must[Messages](b, ToolSearch, `{"limit":2}`); p.Total != 4 || !p.More || p.Messages[0].Raw != "" {
		t.Errorf("a first page: %+v", p)
	}
	if p := must[Messages](b, ToolSearch, `{"limit":2,"page":2,"raw":true}`); p.More || p.Messages[1].Raw != "<134>apc-60 battery empty" {
		t.Errorf("the last page: %+v", p)
	}
}

// An agent has no window to see that a part of its question was passed over.
func TestAQuestionThatMakesNoSenseIsAnError(t *testing.T) {
	b := newBench(t)
	for _, c := range [][3]string{
		{ToolSearch, `{"severity":"bad"}`, "severity is one of"},
		{ToolSearch, `{"from":"yesterday"}`, "from is a time"},
		{ToolSearch, `{"from":"1h","to":"2h"}`, "ends before it starts"},
		{ToolSearch, `{"from":"999999w"}`, "from is a time"},
		{ToolSearch, `{"mode":"sql"}`, "mode is"},
		{ToolSearch, `{"query":"(","mode":"regex"}`, "cannot be read"},
		{ToolSearch, `{"limit":"many"}`, "cannot be read"},
		{ToolGroups, `{"by":"colour"}`, "by is"},
		{ToolGroups, `{"by":"host","mode":"regex","query":"a+"}`, "cannot be counted"},
		{ToolTimeline, `{}`, "where the period starts"},
		{ToolDevices, `{"silent":"long"}`, "silent is"},
		{"rm", `{}`, "no tool is named"},
	} {
		if out, refused := b.ask(c[0], c[1]); out != "" || !strings.Contains(refused, c[2]) {
			t.Errorf("%s %s: %q, %q", c[0], c[1], out, refused)
		}
	}
	if got := b.Answer(context.Background(), Request{Protocol: Protocol + 1, Tool: ToolStatus}); !strings.Contains(got.Error, "updated while it ran") {
		t.Errorf("another version's question: %+v", got)
	}
	b.src.locked = true
	if _, refused := b.ask(ToolSearch, "{}"); refused != ErrLocked.Error() {
		t.Errorf("a locked history: %q", refused)
	}
	if s := must[Status](b, ToolStatus, ""); !s.Locked || s.Stored != 0 {
		t.Errorf("the status then: %+v", s)
	}
}

func TestTheMessagesAreCounted(t *testing.T) {
	b := newBench(t, someMessages()...)
	g := must[Groups](b, ToolGroups, `{"by":"host","limit":1}`)
	if g.Total != 4 || g.Distinct != 3 || len(g.Groups) != 1 || g.Groups[0] != (Count{"core-sw", 2}) {
		t.Errorf("by host: %+v", g)
	}
	s := must[Steps](b, ToolTimeline, `{"from":"4h","steps":4}`)
	var counts []int
	for _, step := range s.Steps {
		counts = append(counts, step.Count)
	}
	if s.Total != 3 || len(counts) != 4 || counts[1] != 1 || counts[3] != 2 {
		t.Errorf("over time: %v of %d", counts, s.Total)
	}
	if !s.Steps[0].To.Equal(s.Steps[1].From) {
		t.Error("the steps leave a hole")
	}
}

// Whoever sends a message writes it.
func TestWhatIsWrittenCannotHide(t *testing.T) {
	b := newBench(t, message(time.Minute, 3, "h", "a", "10.0.0.1", "one\ntwo \x1b[31mred\u202e\u200b "+strings.Repeat("x", 5000)))
	text := must[Messages](b, ToolSearch, "{}").Messages[0].Text
	if !strings.HasPrefix(text, "one two [31mred xxx") || len(text) > textLong+60 || !strings.Contains(text, "characters in all") {
		t.Errorf("%.80q, %d long", text, len(text))
	}
}

func TestMaskedNothingRealIsSaid(t *testing.T) {
	b := newBench(t, someMessages()...)
	b.src.devices = []models.SourceDevice{{Address: "10.20.0.1", Hostname: "core-sw", Hostnames: []string{"core-sw"}, LastSeen: time.Now().Add(-2 * time.Hour),
		AddressInfo: models.AddressInfo{MAC: "04:03:12:aa:bb:cc"}}}
	b.src.AddAlertRule(models.AlertRule{Name: "core", Enabled: true, Hostname: "core-sw", Pattern: "10.20.0.9", MinSeverity: -1})
	b.allow(Access{Enabled: true, Masked: true})
	first := must[Messages](b, ToolSearch, `{"raw":true}`)
	for tool, input := range map[string]string{ToolStatus: "", ToolSearch: `{"raw":true}`, ToolGroups: `{"by":"host"}`, ToolDevices: "", ToolAlerts: "", ToolRouting: ""} {
		out, refused := b.ask(tool, input)
		if refused != "" {
			t.Errorf("%s: %s", tool, refused)
		}
		for _, real := range []string{"10.20.", "core-sw", "web-02", "apc-60", "deploy", "04:03:12"} {
			if strings.Contains(out, real) {
				t.Errorf("%s says %s: %s", tool, real, out)
			}
		}
	}
	// A stand-in is what the agent asks about next.
	name := first.Messages[0].Host
	again := must[Messages](b, ToolSearch, `{"host":"`+name+`","source":"`+first.Messages[0].Source+`"}`)
	if again.Total != 2 || again.Messages[0].Host != name {
		t.Errorf("asked about %s: %+v", name, again)
	}
	if d := must[Devices](b, ToolDevices, `{"search":"`+name+`","silent":"1h"}`); d.Total != 1 {
		t.Errorf("the device called %s: %+v", name, d)
	}
}

// A webhook's address is often its password, and its errors quote it.
func TestADestinationsAddressIsNotSaid(t *testing.T) {
	b := newBench(t)
	const secret = "T000/B000/XXSECRETXX"
	b.src.sinks = []notify.SinkConfig{{ID: "s1", Name: "Chat", Kind: "webhook", Enabled: true,
		Webhook: notify.WebhookSinkConfig{URL: "https://hooks.example.com/" + secret, Headers: map[string]string{"X-Key": secret}}}}
	b.src.log = []notify.DeliveryEntry{{Time: time.Now(), SinkID: "s1", SinkName: "Chat", Target: "https://hooks.example.com/" + secret,
		Error: `Post "https://hooks.example.com/` + secret + `": context deadline exceeded`}, {OK: true}}
	out, _ := b.ask(ToolRouting, "")
	if strings.Contains(out, secret) || strings.Contains(out, "hooks.example") {
		t.Error("said:", out)
	}
	r := must[Routing](b, ToolRouting, "")
	if len(r.Failures) != 1 || r.Failures[0].Destination != "Chat" || !strings.Contains(r.Failures[0].Error, "deadline") {
		t.Errorf("the failures: %+v", r.Failures)
	}
}

func TestAQuestionCrossesTheChannel(t *testing.T) {
	b := newBench(t, someMessages()...)
	ctx := context.Background()
	if _, err := Ask(ctx, b.Dir, Request{Tool: ToolStatus}); !errors.Is(err, localctl.ErrNone) {
		t.Errorf("with nobody there: %v", err)
	}
	// Twice: what the first left is not in the second's way.
	for range 2 {
		stop := b.Listen()
		if _, err := localctl.Listen(b.Dir); !errors.Is(err, localctl.ErrTaken) {
			t.Errorf("a second to answer: %v", err)
		}
		got, err := Ask(ctx, b.Dir, Request{Tool: ToolSearch, Input: json.RawMessage(`{"limit":1}`)})
		if err != nil || got.Error != "" || !strings.Contains(string(got.Output), "core-sw") {
			t.Errorf("%s, %s, %v", got.Output, got.Error, err)
		}
		stop()
		if _, err := Ask(ctx, b.Dir, Request{Tool: ToolStatus}); !errors.Is(err, localctl.ErrNone) {
			t.Errorf("once it stopped: %v", err)
		}
	}
}

// A person who knows the devices writes their real names, and reads them.
func TestNamesAreHiddenFromTheAgentAndGivenBack(t *testing.T) {
	b := newBench(t, someMessages()...)
	b.allow(Access{Enabled: true, Masked: true})
	name := must[Messages](b, ToolSearch, `{"limit":1}`).Messages[0].Host
	hidden := b.Hide("why did core-sw lose 10.20.0.9, and what of new_host-7? host=new_host-7", "new_host-7")
	for _, real := range []string{"core-sw", "10.20.", "new_host"} {
		if strings.Contains(hidden, real) {
			t.Errorf("%s is sent: %q", real, hidden)
		}
	}
	if !strings.Contains(hidden, name) {
		t.Errorf("%s has another name in the question: %q", name, hidden)
	}
	if got := b.Reveal("Look at " + name + "."); got != "Look at core-sw." {
		t.Errorf("read back: %q", got)
	}
}
