package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
	"SyslogStudio/internal/search"
)

// Source is what the answers are read from: the engine the window drives, its
// own or the system service's. Reading is all it can do, whatever is asked:
// this is the only way from an agent to the engine.
type Source interface {
	GetServerStatus() models.ServerStatus
	GetStats() models.ServerStats
	IsStorageReady() bool
	IsEncryptionLocked() bool
	GetStorageStats() models.StorageStats
	QueryMessages(opts models.QueryOptions) models.PagedResult
	QueryMessageGroups(filter models.FilterCriteria, groupField string) []models.GroupSummary
	GetSourceDevices() []models.SourceDevice
	GetAlertRules() []models.AlertRule
	GetSourceRules() []models.SourceRule
	GetAlertHistory() []models.AlertEvent
	GetNotifyRoutes() []notify.Route
	GetNotifySinks() []notify.SinkConfig
	GetNotifyStats() notify.Stats
	GetNotifyLog() []notify.DeliveryEntry
}

// What an agent is told when there is no answer for it, and the person through
// it: each says what to do about it.
var (
	ErrOff      = errors.New("access for AI agents is off in SyslogStudio: the person can switch it on in Settings > AI agent")
	ErrLocked   = errors.New("SyslogStudio's history is encrypted and locked: the person has to open its window and type the password")
	ErrStarting = errors.New("SyslogStudio's history is not open yet: ask again in a few seconds")
)

// Answerer answers an agent's questions about the directory Dir, from what
// Source gives.
type Answerer struct {
	Dir     string
	Version string
	// Source is what to read from now, and what to call once done with it.
	Source func() (src Source, done func(), err error)

	// The stand-ins given while the access is masked, the same from one
	// question to the next so that a host keeps its name in a conversation.
	masks standIns
	// busy holds a place for each question being answered: a search reads the
	// whole history when nothing narrows it, and an agent that asks ten at
	// once must not take the disk from the messages arriving.
	busyOnce sync.Once
	busy     chan struct{}
}

// atOnce is how many questions are answered at a time.
const atOnce = 2

// Request is a question, as it crosses the channel.
type Request struct {
	// Protocol is refused when it is not this build's: the agent's program may
	// have started the version installed since.
	Protocol int             `json:"protocol"`
	Client   string          `json:"client,omitempty"`
	Tool     string          `json:"tool"`
	Input    json.RawMessage `json:"input,omitempty"`
}

// Protocol is bumped when a question or an answer changes shape.
const Protocol = 1

// Answer is what comes back: the tool's output, or why there is none.
type Answer struct {
	Output json.RawMessage `json:"output,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Answer answers one question, and records it. The person is told that every
// call is recorded, so one that cannot be is not answered.
func (a *Answerer) Answer(ctx context.Context, req Request) Answer {
	start := time.Now()
	call := Call{Time: start.UTC(), Client: Cut(OneLine(req.Client), 80), Tool: Cut(OneLine(req.Tool), 40), Outcome: Answered}
	out, asked, err := a.answer(ctx, req)
	call.Millis = time.Since(start).Milliseconds()
	call.Asked = Cut(OneLine(asked), 400)
	var body []byte
	if err == nil {
		body, err = json.Marshal(out)
	}
	if err != nil {
		call.Outcome, call.Error = Failed, Cut(OneLine(err.Error()), 400)
		if errors.Is(err, ErrOff) {
			call.Outcome = Refused
		}
	}
	if rerr := Record(a.Dir, call); rerr != nil {
		slog.Error("agent: the call could not be recorded", "error", rerr)
		return Answer{Error: "SyslogStudio could not record this call, and answers none that it cannot record"}
	}
	if err != nil {
		return Answer{Error: err.Error()}
	}
	return Answer{Output: body}
}

// answer is the output, and what was asked in words.
func (a *Answerer) answer(ctx context.Context, req Request) (out any, asked string, err error) {
	t, known := tools[req.Tool]
	if known {
		asked = describe(req.Input)
	}
	access, err := Load(a.Dir)
	if err != nil {
		return nil, asked, fmt.Errorf("the access for AI agents could not be read, and nothing is allowed: %w", err)
	}
	switch {
	case !access.Enabled:
		return nil, asked, ErrOff
	case req.Protocol != Protocol:
		return nil, asked, errors.New("SyslogStudio was updated while it ran: it has to be closed and opened again before it can answer")
	case !known:
		return nil, asked, fmt.Errorf("no tool is named %q", Cut(OneLine(req.Tool), 40))
	}

	a.busyOnce.Do(func() { a.busy = make(chan struct{}, atOnce) })
	select {
	case a.busy <- struct{}{}:
	case <-ctx.Done():
		return nil, asked, errTooLong
	}
	type result struct {
		out any
		err error
	}
	got := make(chan result, 1)
	go func() {
		defer func() { <-a.busy }()
		// An agent's question must not end the receiver.
		defer func() {
			if p := recover(); p != nil {
				slog.Error("agent: a question panicked", "tool", req.Tool, "panic", p, "stack", string(debug.Stack()))
				got <- result{err: errors.New("SyslogStudio failed on this question")}
			}
		}()
		q, done, err := a.question(ctx, access)
		if err != nil {
			got <- result{err: err}
			return
		}
		defer done()
		v, err := t(q, req.Input)
		got <- result{v, err}
	}()
	select {
	case r := <-got:
		return r.out, asked, r.err
	case <-ctx.Done():
		// The query runs to its end, its place held: SQLite is not told.
		return nil, asked, errTooLong
	}
}

var errTooLong = errors.New("this took too long: narrow the period, or the filter")

// describe is the question's input as the record shows it: its fields and
// their values, without the braces of JSON.
func describe(input json.RawMessage) string {
	var fields map[string]any
	if json.Unmarshal(input, &fields) != nil {
		return ""
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, name := range names {
		if v := fields[name]; v != nil && v != "" && v != false && v != 0.0 {
			fmt.Fprintf(&b, "%s: %v  ", name, v)
		}
	}
	return strings.TrimSpace(b.String())
}

// question is one being answered.
type question struct {
	ctx     context.Context
	src     Source
	version string
	now     time.Time
	masks   *standIns // nil when the real values are shown
}

func (a *Answerer) question(ctx context.Context, access Access) (*question, func(), error) {
	src, done, err := a.Source()
	if err != nil {
		return nil, nil, err
	}
	q := &question{ctx: ctx, src: src, version: a.Version, now: time.Now()}
	if access.Masked {
		q.masks = &a.masks
	}
	return q, done, nil
}

// tools are what answers each.
var tools = map[string]func(*question, json.RawMessage) (any, error){
	ToolStatus:   tool((*question).status),
	ToolSearch:   tool((*question).search),
	ToolGroups:   tool((*question).groups),
	ToolTimeline: tool((*question).timeline),
	ToolDevices:  tool((*question).devices),
	ToolAlerts:   tool((*question).alerts),
	ToolRouting:  tool((*question).routing),

	ToolProposeAlert:  tool((*question).proposeAlert),
	ToolProposeSource: tool((*question).proposeSource),
	ToolProposeRoute:  tool((*question).proposeRoute),
	ToolProposeFilter: tool((*question).proposeFilter),
}

func tool[In, Out any](run func(*question, In) (Out, error)) func(*question, json.RawMessage) (any, error) {
	return func(q *question, input json.RawMessage) (any, error) {
		var in In
		if len(input) > 0 {
			if err := json.Unmarshal(input, &in); err != nil {
				return nil, fmt.Errorf("the question cannot be read: %w", err)
			}
		}
		return run(q, in)
	}
}

func (q *question) status(Nothing) (Status, error) {
	st, stats := q.src.GetServerStatus(), q.src.GetStats()
	out := Status{
		Version: q.version, Now: q.now, Receiving: st.Running, Error: q.text("", st.Error, 400), MessagesPerSecond: stats.MessagesPerSec,
		SinceStart: stats.TotalMessages, BySeverity: stats.MessagesByLevel, Locked: q.src.IsEncryptionLocked(), Masked: q.masks != nil,
		Listeners: []Listener{},
	}
	for _, l := range []struct {
		name    string
		on, run bool
		port    int
	}{
		{"udp", st.Config.UDPEnabled, st.UDPRunning, st.Config.UDPPort},
		{"tcp", st.Config.TCPEnabled, st.TCPRunning, st.Config.TCPPort},
		{"tls", st.Config.TLSEnabled, st.TLSRunning, st.Config.TLSPort},
	} {
		if l.on || l.run {
			out.Listeners = append(out.Listeners, Listener{l.name, l.port, l.run})
		}
	}
	if !out.Locked && q.src.IsStorageReady() {
		s := q.src.GetStorageStats()
		out.Stored, out.Oldest, out.Dropped = s.MessageCount, s.OldestTimestamp, s.DroppedWrites
	}
	return out, nil
}

// history says whether the stored messages can be read.
func (q *question) history() error {
	if q.src.IsEncryptionLocked() {
		return ErrLocked
	}
	if !q.src.IsStorageReady() {
		return ErrStarting
	}
	return nil
}

// severities are the names an agent may use, most urgent first.
var severities = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func severity(name string) (int, error) {
	i := slices.Index(severities, strings.ToLower(name))
	if i < 0 {
		return 0, fmt.Errorf("severity is one of %s, not %q", strings.Join(severities, ", "), name)
	}
	return i, nil
}

// criteria is the filter as the history takes it. What it would pass over in
// silence is an error here: an agent has no window to see that a word it wrote
// was not applied.
func (q *question) criteria(f Filter) (models.FilterCriteria, error) {
	c := models.FilterCriteria{
		Search: q.realPattern(f.Query, f.Mode == search.ModeRegex), SearchMode: f.Mode,
		Hostname: q.real(f.Host), AppName: q.real(f.App), SourceIP: q.real(f.Source),
	}
	switch f.Mode {
	case "", search.ModeText, search.ModeFTS, search.ModeRegex:
	default:
		return c, fmt.Errorf("mode is text, fts or regex, not %q", f.Mode)
	}
	if plan := search.Compile(c.Search, f.Mode); plan.Error != nil {
		return c, fmt.Errorf("the query cannot be read (%s)", plan.Error.Error())
	}
	if f.Severity != "" {
		i, err := severity(f.Severity)
		if err != nil {
			return c, err
		}
		for s := range i + 1 {
			c.Severities = append(c.Severities, s)
		}
	}
	from, err := q.when("from", f.From)
	if err != nil {
		return c, err
	}
	to, err := q.when("to", f.To)
	if err != nil {
		return c, err
	}
	if !from.IsZero() {
		c.DateFrom = from.Format(time.RFC3339Nano)
	}
	if !to.IsZero() {
		c.DateTo = to.Format(time.RFC3339Nano)
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		return c, errors.New("the period ends before it starts")
	}
	return c, nil
}

var ago = regexp.MustCompile(`^(\d{1,6})(s|m|h|d|w)$`)

// when reads a bound of a period: a moment, or how long ago.
func (q *question) when(name, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, ok := lasting(s); ok {
		return q.now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%s is a time such as 2026-12-22T08:00:00Z, or how long ago, such as 30m, 6h or 7d, not %q", name, s)
}

func lasting(s string) (time.Duration, bool) {
	m := ago.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, false
	}
	var n int
	_, _ = fmt.Sscan(m[1], &n)
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	// Past two centuries, a duration wraps round.
	if n > int(100*365*24*time.Hour/unit) {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// How much of a message is said. An agent's program cuts an answer that is too
// long, about 25,000 tokens, without saying where: a full page stays under it.
const (
	textLong = 500
	rawLong  = 1500
	// pageLong is what the messages of a page may come to, in characters.
	pageLong = 60_000
)

// bounded is what was asked for, or the usual when nothing was.
func bounded(asked, usual, most int) int {
	if asked <= 0 {
		return usual
	}
	return min(asked, most)
}

func (q *question) search(in Search) (Messages, error) {
	if err := q.history(); err != nil {
		return Messages{}, err
	}
	c, err := q.criteria(in.Filter)
	if err != nil {
		return Messages{}, err
	}
	size, page := bounded(in.Limit, 30, 100), max(in.Page, 1)
	dir := "desc"
	if in.OldestFirst {
		dir = "asc"
	}
	got := q.src.QueryMessages(models.QueryOptions{Filter: c, Page: page, PageSize: size, SortField: "timestamp", SortDir: dir})
	out := Messages{Total: got.Total, Page: page, More: page*size < got.Total, Messages: []Message{}}
	// The room there is, shared between the messages: all of them shorter
	// rather than some of them missing, which a page number could not say.
	text, raw := textLong, rawLong
	if n := len(got.Messages); n > 0 && in.Raw {
		raw = min(raw, max(200, pageLong/n-text))
	}
	for i := range got.Messages {
		m := &got.Messages[i]
		one := Message{
			Time: m.Timestamp, Received: m.ReceivedAt, Severity: m.SeverityLabel, Facility: m.FacilityLabel,
			Host: q.host(m.Hostname), App: q.text(m.Hostname, m.AppName, 100), ProcID: Cut(OneLine(m.ProcID), 60), MsgID: Cut(OneLine(m.MsgID), 60),
			Source: q.ip(m.SourceIP), Protocol: m.Protocol, Text: q.text(m.Hostname, m.Message, text),
		}
		if in.Raw {
			one.Raw, one.Structured = q.text(m.Hostname, m.RawMessage, raw), q.text(m.Hostname, m.StructuredData, raw)
		}
		out.Messages = append(out.Messages, one)
	}
	return out, nil
}

func (q *question) groups(in Group) (Groups, error) {
	if err := q.history(); err != nil {
		return Groups{}, err
	}
	field, shown := "", func(s string) string { return q.text("", s, 200) }
	switch in.By {
	case "severity":
		field = search.GroupSeverity
	case "host":
		field, shown = search.GroupHostname, q.host
	case "app":
		field = search.GroupAppName
	case "source":
		field, shown = search.GroupSourceIP, q.ip
	default:
		return Groups{}, fmt.Errorf("by is severity, host, app or source, not %q", in.By)
	}
	if in.Mode == search.ModeRegex && in.Query != "" {
		// The history counts without reading the messages, and would count
		// those the expression leaves out.
		return Groups{}, errors.New("a regular expression cannot be counted: use words, or log_search, whose total is right")
	}
	c, err := q.criteria(in.Filter)
	if err != nil {
		return Groups{}, err
	}
	all := q.src.QueryMessageGroups(c, field)
	out := Groups{Distinct: len(all), Groups: []Count{}}
	for i, g := range all {
		out.Total += g.Count
		if i < bounded(in.Limit, 30, 200) {
			out.Groups = append(out.Groups, Count{shown(g.Key), g.Count})
		}
	}
	return out, nil
}

func (q *question) timeline(in Timeline) (Steps, error) {
	if err := q.history(); err != nil {
		return Steps{}, err
	}
	if in.From == "" {
		return Steps{}, errors.New("say where the period starts, in from")
	}
	if in.Mode == search.ModeRegex && in.Query != "" {
		return Steps{}, errors.New("a regular expression is too slow to be counted step by step: use words")
	}
	c, err := q.criteria(in.Filter)
	if err != nil {
		return Steps{}, err
	}
	from, _ := q.when("from", in.From)
	to, _ := q.when("to", in.To)
	if to.IsZero() {
		to = q.now
	}
	n := time.Duration(bounded(in.Steps, 12, 24))
	each := to.Sub(from) / n
	if each <= 0 {
		return Steps{}, errors.New("the period ends before it starts")
	}
	out := Steps{Steps: []Step{}}
	for i := range n {
		if q.ctx.Err() != nil {
			return Steps{}, errTooLong
		}
		s := Step{From: from.Add(i * each), To: from.Add((i + 1) * each)}
		if i == n-1 {
			s.To = to
		}
		c.DateFrom, c.DateTo = s.From.Format(time.RFC3339Nano), s.To.Format(time.RFC3339Nano)
		s.Count = q.src.QueryMessages(models.QueryOptions{Filter: c, Page: 1, PageSize: 1, SortField: "timestamp", SortDir: "desc"}).Total
		out.Total += s.Count
		out.Steps = append(out.Steps, s)
	}
	return out, nil
}

func (q *question) devices(in DeviceSearch) (Devices, error) {
	var silent time.Duration
	if in.Silent != "" {
		d, ok := lasting(in.Silent)
		if !ok {
			return Devices{}, fmt.Errorf("silent is how long, such as 15m or 2h, not %q", in.Silent)
		}
		silent = d
	}
	look := in.Search
	if q.masks != nil {
		look = q.masks.Real(look)
	}
	look = strings.ToLower(look)
	all := slices.DeleteFunc(slices.Clone(q.src.GetSourceDevices()), func(d models.SourceDevice) bool {
		if silent > 0 && q.now.Sub(d.LastSeen) < silent {
			return true
		}
		return look != "" && !strings.Contains(strings.ToLower(d.Address+"\n"+d.Hostname+"\n"+strings.Join(d.Hostnames, "\n")), look)
	})
	slices.SortStableFunc(all, func(x, y models.SourceDevice) int { return y.LastSeen.Compare(x.LastSeen) })
	out := Devices{Total: len(all), Devices: []Device{}}
	for _, d := range all[:min(len(all), bounded(in.Limit, 50, 200))] {
		one := Device{
			Address: q.ip(d.Address), App: q.text(d.Hostname, d.AppName, 100), Protocol: d.Protocol, MAC: d.MAC, Vendor: d.Vendor,
			FirstSeen: d.FirstSeen, LastSeen: d.LastSeen, Messages: d.Messages, PerMinute: d.PerMinute, NonStandard: d.NonStandard,
			ReadBy: q.text("", d.ReadBy, 100),
		}
		if q.masks != nil {
			one.MAC = q.masks.MAC(d.MAC)
		}
		for _, h := range d.Hostnames[:min(len(d.Hostnames), 10)] {
			one.Hostnames = append(one.Hostnames, q.host(h))
		}
		out.Devices = append(out.Devices, one)
	}
	return out, nil
}

func (q *question) alerts(in AlertSearch) (Alerts, error) {
	if q.src.IsEncryptionLocked() {
		return Alerts{}, ErrLocked
	}
	raised := slices.Clone(q.src.GetAlertHistory())
	slices.SortStableFunc(raised, func(x, y models.AlertEvent) int { return y.Timestamp.Compare(x.Timestamp) })
	out := Alerts{Rules: []AlertRule{}, Total: len(raised), Raised: []AlertEvent{}}
	for _, r := range q.src.GetAlertRules() {
		severity := "any"
		if r.MinSeverity >= 0 {
			severity = models.SeverityToLabel(models.Severity(r.MinSeverity))
		}
		out.Rules = append(out.Rules, AlertRule{
			Name: q.text("", r.Name, 200), Enabled: r.Enabled, Severity: severity,
			Pattern: q.text(r.Hostname, r.Pattern, 400), Regex: r.UseRegex, Host: q.host(r.Hostname), App: q.text("", r.AppName, 100), Cooldown: r.Cooldown,
		})
	}
	for _, e := range raised[:min(len(raised), bounded(in.Limit, 30, 100))] {
		out.Raised = append(out.Raised, AlertEvent{
			Time: e.Timestamp, Rule: q.text("", e.RuleName, 200), Severity: e.Severity, Host: q.host(e.Hostname), Text: q.text(e.Hostname, e.Message, textLong),
		})
	}
	return out, nil
}

// address is one in an error's text. The error of a webhook quotes it whole,
// and it is often all it takes to write to someone's channel.
var address = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s"']+`)

func (q *question) routing(Nothing) (Routing, error) {
	if q.src.IsEncryptionLocked() {
		return Routing{}, ErrLocked
	}
	stats := q.src.GetNotifyStats()
	out := Routing{
		Matched: stats.Matched, Delivered: stats.Delivered, Failed: stats.Failed, Dropped: stats.Dropped, Looped: stats.Looped, Blocked: stats.Blocked,
		Routes: []Route{}, Destinations: []Destination{}, Failures: []Failure{},
	}
	names := map[string]string{}
	for _, s := range q.src.GetNotifySinks() {
		names[s.ID] = q.text("", s.Name, 200)
		out.Destinations = append(out.Destinations, Destination{
			Name: names[s.ID], Kind: s.Kind, Enabled: s.Enabled, CutOff: slices.Contains(stats.Tripped, s.Name) || slices.Contains(stats.Tripped, s.ID),
		})
	}
	routes := slices.Clone(q.src.GetNotifyRoutes())
	slices.SortStableFunc(routes, func(x, y notify.Route) int { return cmp.Compare(x.Priority, y.Priority) })
	for _, r := range routes {
		one := Route{Name: q.text("", r.Name, 200), Enabled: r.Enabled, Stop: r.Stop, Destinations: []string{}}
		for _, id := range r.SinkIDs {
			if name, ok := names[id]; ok {
				one.Destinations = append(one.Destinations, name)
			}
		}
		out.Routes = append(out.Routes, one)
	}
	log := slices.DeleteFunc(slices.Clone(q.src.GetNotifyLog()), func(e notify.DeliveryEntry) bool { return e.OK })
	slices.SortStableFunc(log, func(x, y notify.DeliveryEntry) int { return y.Time.Compare(x.Time) })
	for _, e := range log[:min(len(log), 20)] {
		out.Failures = append(out.Failures, Failure{
			Time: e.Time, Destination: q.text("", e.SinkName, 200), Attempts: e.Attempts,
			Error: q.text("", address.ReplaceAllString(e.Error, "(its address)"), 400),
		})
	}
	return out, nil
}

// real is what an agent wrote, with the real names in the place of the
// stand-ins it was given.
func (q *question) real(s string) string { return q.realPattern(s, false) }

func (q *question) realPattern(s string, regex bool) string {
	switch {
	case q.masks == nil:
		return s
	case regex:
		return q.masks.RealPattern(s)
	}
	return q.masks.Real(s)
}

// host, ip and text are values as the agent may see them: real, or stand-ins.

func (q *question) host(s string) string {
	if q.masks != nil {
		s = q.masks.Host(s)
	}
	return Cut(OneLine(s), 200)
}

func (q *question) ip(s string) string {
	if q.masks != nil {
		s = q.masks.IP(s)
	}
	return Cut(OneLine(s), 200)
}

// text is what a device of that host wrote, in at most n characters. Masked
// before it is cut: half an address would not be known for one.
func (q *question) text(host, s string, n int) string {
	if q.masks != nil {
		s = q.masks.TextFrom(host, s)
	}
	return Cut(OneLine(s), n)
}

// OneLine is s with what would break a line taken out, and what hides in one:
// the characters that are not printed, terminals' codes and those that turn
// the direction of the text among them.
func OneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

// Cut is s in at most n characters, saying so when it is not whole.
func Cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return fmt.Sprintf("%s… (cut, %d characters in all)", string(r[:n]), len(r))
}
