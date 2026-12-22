package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"SyslogStudio/internal/alert"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
	"SyslogStudio/internal/search"
	"SyslogStudio/internal/sources"
)

// What the assistant proposes and the person applies (design/mcp.md): an alert
// rule, a source rule, a routing rule, a saved filter. Answering such a call
// checks what is proposed and tries it on the history, and changes nothing.
// The window, which sees the call go by, makes the same Proposal of the same
// words, shows it, and applies it when the person says so.

// The tools that propose. They are offered to the assistant alone: an agent
// connected from outside has no window to show a proposal in.
const (
	ToolProposeAlert  = "alert_rule_propose"
	ToolProposeSource = "source_rule_propose"
	ToolProposeRoute  = "route_propose"
	ToolProposeFilter = "filter_propose"
)

// AssistantFlag is the option of `SyslogStudio mcp` that offers them.
const AssistantFlag = "assistant"

// Proposes says whether a tool is one of them.
func Proposes(name string) bool {
	return name == ToolProposeAlert || name == ToolProposeSource || name == ToolProposeRoute || name == ToolProposeFilter
}

// About is what every proposal has.
type About struct {
	Name    string `json:"name" jsonschema:"a short name, in the person's language"`
	Summary string `json:"summary,omitempty" jsonschema:"what it does and why, in a line, in the person's language"`
	TryOnly bool   `json:"tryOnly,omitempty" jsonschema:"only check it and say what it matches: nothing is shown to the person"`
}

// AlertProposal is a rule that raises an alert.
type AlertProposal struct {
	About
	Severity string `json:"severity,omitempty" jsonschema:"the least urgent severity it looks at, with everything more urgent: emergency, alert, critical, error, warning, notice, info or debug; any when left out"`
	Pattern  string `json:"pattern,omitempty" jsonschema:"text the message contains, in any case; or a Go regular expression, with regex"`
	Regex    bool   `json:"regex,omitempty"`
	Host     string `json:"host,omitempty" jsonschema:"text the hostname contains"`
	App      string `json:"app,omitempty" jsonschema:"text the application name contains"`
	Cooldown *int   `json:"cooldownSeconds,omitempty" jsonschema:"how long it stays quiet after an alert: 60 when left out, 3600 at most"`
}

// SourceProposal is a rule that reads a device's messages another way.
type SourceProposal struct {
	About
	Sources  []string `json:"sources,omitempty" jsonschema:"the addresses its messages arrive from: an address, a range such as 10.0.0.0/24, or a pattern such as 10.0.0.*"`
	Hosts    []string `json:"hosts,omitempty" jsonschema:"hostnames as they are read without the rule; fw-* is a pattern"`
	Apps     []string `json:"apps,omitempty" jsonschema:"application names as they are read without the rule; may be patterns"`
	Contains string   `json:"contains,omitempty" jsonschema:"a Go regular expression found in the raw message: what tells devices apart behind a relay"`

	Format      string `json:"format,omitempty" jsonschema:"how the message is written: auto (the default, keeps the reading), json, logfmt, access (web servers' access logs), apache (its error log), klog, logcat, epoch, bsd or custom, which needs pattern"`
	Pattern     string `json:"pattern,omitempty" jsonschema:"for custom: a Go regular expression with named groups among time, level, host, app and msg. It reads what follows the priority when the header is not standard, the message text when it is"`
	TimeLayout  string `json:"timeLayout,omitempty" jsonschema:"for custom: a Go reference layout for the time, such as 2006-01-02 15:04:05, when it is not an ordinary one"`
	JSONTime    string `json:"jsonTime,omitempty" jsonschema:"for json: the field that has the time, when it is not an ordinary name; the same for the four below"`
	JSONLevel   string `json:"jsonLevel,omitempty"`
	JSONMessage string `json:"jsonMessage,omitempty"`
	JSONHost    string `json:"jsonHost,omitempty"`
	JSONApp     string `json:"jsonApp,omitempty"`
	Timezone    string `json:"timezone,omitempty" jsonschema:"the device's time zone, such as Europe/Paris, for times written without one"`

	Hostname           string `json:"hostname,omitempty" jsonschema:"the hostname to give its messages, for a device that sends the wrong one"`
	HostnameFromSource bool   `json:"hostnameFromSource,omitempty" jsonschema:"use the address they arrive from as the hostname"`
	NoHostname         bool   `json:"noHostname,omitempty" jsonschema:"the device sends no hostname, and the first word of its text was taken for one"`
	AppName            string `json:"appName,omitempty" jsonschema:"the application to give its messages"`
	ArrivalTime        bool   `json:"arrivalTime,omitempty" jsonschema:"use the time of arrival, for a device whose clock is wrong"`
	LevelFrom          string `json:"levelFrom,omitempty" jsonschema:"where the severity comes from: priority (always the header's), message (a level written in the text), or left out for automatic"`
	Encoding           string `json:"encoding,omitempty" jsonschema:"when it is not UTF-8: windows-1252, iso-8859-1 or iso-8859-15"`
}

// RouteProposal is a rule that sends messages on.
type RouteProposal struct {
	About
	Destinations []string `json:"destinations" jsonschema:"where to send them, by the names the routing tool gives; a new destination is the person's to make"`
	Severity     string   `json:"severity,omitempty" jsonschema:"the least urgent severity to send, with everything more urgent; any when left out"`
	Hosts        []string `json:"hosts,omitempty" jsonschema:"hostnames; web-* is a pattern"`
	Apps         []string `json:"apps,omitempty" jsonschema:"application names; may be patterns"`
	Sources      []string `json:"sources,omitempty" jsonschema:"addresses, ranges such as 10.0.0.0/8 or patterns with *"`
	Pattern      string   `json:"pattern,omitempty" jsonschema:"text the message contains, in any case; or a Go regular expression, with regex"`
	Regex        bool     `json:"regex,omitempty"`
	Stop         bool     `json:"stop,omitempty" jsonschema:"what it matches is not offered to the rules after it"`
}

// FilterProposal is a filter of the log, kept under a name.
type FilterProposal struct {
	About
	Query    string `json:"query,omitempty" jsonschema:"as log_search takes it, with mode"`
	Mode     string `json:"mode,omitempty" jsonschema:"text (the default), fts or regex"`
	Severity string `json:"severity,omitempty" jsonschema:"the least urgent severity to keep, with everything more urgent"`
	Host     string `json:"host,omitempty" jsonschema:"text the hostname contains"`
	App      string `json:"app,omitempty" jsonschema:"text the application name contains"`
	Source   string `json:"source,omitempty" jsonschema:"an address, a range or a pattern with *"`
}

// Tried is what a proposal does to the messages there are.
type Tried struct {
	Shown    bool      `json:"shown" jsonschema:"the person sees it, and decides"`
	Looked   int       `json:"looked" jsonschema:"how many of the latest messages it was tried on"`
	Matched  int       `json:"matched" jsonschema:"how many of those it matches; for a filter, how many it keeps in the whole history"`
	Examples []Message `json:"examples" jsonschema:"some of them; for a source rule, as they are read with it, beside their raw text"`
	Note     string    `json:"note,omitempty"`
}

// Proposal is one ready to be applied, with the real names: exactly one of
// Alert, Source, Route and Filter is there.
type Proposal struct {
	About
	Alert  *models.AlertRule
	Source *models.SourceRule
	Route  *notify.Route
	Filter *models.FilterCriteria
	// To are the names of a route's destinations.
	To []string

	// Tried says it was tried on Looked messages, of which Matched matched.
	// The history may be locked, or empty.
	Tried           bool
	Looked, Matched int
}

const (
	proposed   = "It is shown to the person, who decides. Say in a line what it does; do not say that it is in place, nor repeat its fields."
	triedOn    = 1000
	nameMax    = 100
	examplesOf = 3
)

// Plan makes a proposal of a call the agent made, for the window to show. It
// is not recorded: the call was, when it was answered.
func (a *Answerer) Plan(tool, input string) (*Proposal, error) {
	access, err := Load(a.Dir)
	if err != nil {
		return nil, err
	}
	q, done, err := a.question(context.Background(), access)
	if err != nil {
		return nil, err
	}
	defer done()
	var p *Proposal
	switch raw := json.RawMessage(input); tool {
	case ToolProposeAlert:
		p, _, err = planned(raw, q.alertRule)
	case ToolProposeSource:
		p, _, err = planned(raw, q.sourceRule)
	case ToolProposeRoute:
		p, _, err = planned(raw, q.route)
	case ToolProposeFilter:
		p, _, err = planned(raw, q.filter)
	default:
		return nil, fmt.Errorf("%q proposes nothing", tool)
	}
	return p, err
}

func planned[In any](raw json.RawMessage, plan func(In) (*Proposal, Tried, error)) (*Proposal, Tried, error) {
	var in In
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, Tried{}, err
	}
	return plan(in)
}

func (q *question) proposeAlert(in AlertProposal) (Tried, error)   { return answered(q.alertRule(in)) }
func (q *question) proposeSource(in SourceProposal) (Tried, error) { return answered(q.sourceRule(in)) }
func (q *question) proposeRoute(in RouteProposal) (Tried, error)   { return answered(q.route(in)) }
func (q *question) proposeFilter(in FilterProposal) (Tried, error) { return answered(q.filter(in)) }

func answered(p *Proposal, t Tried, err error) (Tried, error) {
	if err != nil {
		return Tried{}, err
	}
	t.Looked, t.Matched, t.Shown = p.Looked, p.Matched, !p.TryOnly
	if t.Examples == nil {
		t.Examples = []Message{}
	}
	if !p.Tried {
		t.Note = strings.TrimSpace("The history cannot be read now, so it was not tried. " + t.Note)
	}
	if t.Shown {
		t.Note = strings.TrimSpace(proposed + " " + t.Note)
	}
	return t, nil
}

// about is a proposal's name and summary, whose stand-ins become the real
// names: the person reads them, and the name is kept.
func (q *question) about(in About, taken []string) (About, error) {
	in.Name = strings.TrimSpace(OneLine(q.real(in.Name)))
	in.Summary = strings.TrimSpace(OneLine(q.real(in.Summary)))
	if in.Name == "" {
		return in, errors.New("give it a name")
	}
	if len([]rune(in.Name)) > nameMax {
		return in, fmt.Errorf("the name is longer than %d characters", nameMax)
	}
	if slices.ContainsFunc(taken, func(n string) bool { return strings.EqualFold(strings.TrimSpace(n), in.Name) }) {
		return in, errors.New("there is one of that name already: only a new one can be proposed, and the person changes those there are")
	}
	return in, nil
}

// addresses are entries as a rule takes them. Of stand-ins, a range means
// nothing: the real addresses behind it are not together.
func (q *question) addresses(list []string) ([]string, error) {
	var out []string
	for _, s := range list {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if q.masks != nil && strings.ContainsAny(s, "/*?") {
			return nil, fmt.Errorf("the addresses you see are stand-ins, and %q is a range of them: name each address", s)
		}
		s = q.real(s)
		if err := search.CheckAddressEntry(s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (q *question) globs(list []string) ([]string, error) {
	var out []string
	for _, s := range list {
		if s = strings.TrimSpace(q.real(s)); s == "" {
			continue
		}
		if _, err := path.Match(s, ""); err != nil {
			return nil, fmt.Errorf("%q is not a valid pattern", s)
		}
		out = append(out, s)
	}
	return out, nil
}

// latest are the messages last received that a filter keeps, and whether the
// history could be read.
func (q *question) latest(f models.FilterCriteria) ([]models.SyslogMessage, bool) {
	if q.history() != nil {
		return nil, false
	}
	return q.src.QueryMessages(models.QueryOptions{Filter: f, Page: 1, PageSize: triedOn, SortField: "timestamp", SortDir: "desc"}).Messages, true
}

func upTo(severity int) []int {
	if severity < 0 {
		return nil
	}
	var out []int
	for s := range severity + 1 {
		out = append(out, s)
	}
	return out
}

// try counts what matches among the latest messages a filter keeps.
func (q *question) try(p *Proposal, t *Tried, f models.FilterCriteria, matches func(models.SyslogMessage) bool) {
	var all []models.SyslogMessage
	all, p.Tried = q.latest(f)
	p.Looked = len(all)
	for i := range all {
		if !matches(all[i]) {
			continue
		}
		if p.Matched++; len(t.Examples) < examplesOf {
			t.Examples = append(t.Examples, q.example(&all[i]))
		}
	}
	if p.Tried && p.Looked > 0 && p.Matched == 0 {
		t.Note = "None of the messages it was tried on matches: say so, unless it waits for something that has not happened yet."
	}
}

func (q *question) example(m *models.SyslogMessage) Message {
	return Message{
		Time: m.Timestamp, Received: m.ReceivedAt, Severity: m.SeverityLabel, Facility: m.FacilityLabel,
		Host: q.host(m.Hostname), App: q.text(m.Hostname, m.AppName, 100), Source: q.ip(m.SourceIP), Protocol: m.Protocol,
		Text: q.text(m.Hostname, m.Message, 400),
	}
}

func (q *question) alertRule(in AlertProposal) (*Proposal, Tried, error) {
	var t Tried
	var taken []string
	for _, r := range q.src.GetAlertRules() {
		taken = append(taken, r.Name)
	}
	about, err := q.about(in.About, taken)
	if err != nil {
		return nil, t, err
	}
	r := models.AlertRule{
		Name: about.Name, Enabled: true, MinSeverity: -1, Cooldown: 60, UseRegex: in.Regex && in.Pattern != "",
		Pattern: q.realPattern(in.Pattern, in.Regex), Hostname: strings.TrimSpace(q.real(in.Host)), AppName: strings.TrimSpace(q.real(in.App)),
	}
	if in.Severity != "" {
		if r.MinSeverity, err = severity(in.Severity); err != nil {
			return nil, t, err
		}
	}
	if in.Cooldown != nil {
		if r.Cooldown = *in.Cooldown; r.Cooldown < 0 || r.Cooldown > 3600 {
			return nil, t, errors.New("cooldownSeconds is between 0 and 3600")
		}
	}
	if r.MinSeverity < 0 && strings.TrimSpace(r.Pattern) == "" && r.Hostname == "" && r.AppName == "" {
		return nil, t, errors.New("it would raise an alert at every message: give a severity, a pattern, a host or an application")
	}
	matches, err := alert.Matcher(r)
	if err != nil {
		return nil, t, fmt.Errorf("the pattern does not compile: %w", err)
	}
	p := &Proposal{About: about, Alert: &r}
	q.try(p, &t, models.FilterCriteria{Severities: upTo(r.MinSeverity), Hostname: r.Hostname, AppName: r.AppName}, matches)
	return p, t, nil
}

func (q *question) route(in RouteProposal) (*Proposal, Tried, error) {
	var t Tried
	if q.src.IsEncryptionLocked() {
		return nil, t, ErrLocked
	}
	routes := q.src.GetNotifyRoutes()
	var taken []string
	last, stops := 0, ""
	for _, r := range routes {
		taken, last = append(taken, r.Name), max(last, r.Priority)
		if r.Enabled && r.Stop {
			stops = r.Name
		}
	}
	about, err := q.about(in.About, taken)
	if err != nil {
		return nil, t, err
	}
	r := notify.Route{Name: about.Name, Enabled: true, Priority: last + 10, Stop: in.Stop, Match: notify.RouteMatch{
		Pattern: q.realPattern(in.Pattern, in.Regex), UseRegex: in.Regex && in.Pattern != "",
	}}
	m := &r.Match
	if m.Hostnames, err = q.globs(in.Hosts); err != nil {
		return nil, t, err
	}
	if m.AppNames, err = q.globs(in.Apps); err != nil {
		return nil, t, err
	}
	if m.Sources, err = q.addresses(in.Sources); err != nil {
		return nil, t, err
	}
	least := -1
	if in.Severity != "" {
		if least, err = severity(in.Severity); err != nil {
			return nil, t, err
		}
		m.MaxSeverity = &least
	}
	p := &Proposal{About: about, Route: &r}
	sinks := q.src.GetNotifySinks()
	for _, name := range in.Destinations {
		// By the name the agent was given, which a stand-in may be part of.
		of := func(s notify.SinkConfig) bool {
			return strings.EqualFold(q.text("", s.Name, 200), strings.TrimSpace(name))
		}
		i := slices.IndexFunc(sinks, of)
		if i < 0 {
			return nil, t, fmt.Errorf("there is no destination %q: the routing tool lists them, and the person makes a new one in Routing", name)
		}
		if slices.ContainsFunc(sinks[i+1:], of) {
			return nil, t, fmt.Errorf("several destinations are named %q: the person has to give them different names first", name)
		}
		if !sinks[i].Enabled {
			t.Note = fmt.Sprintf("The destination %q is switched off: nothing leaves until the person switches it on.", name)
		}
		if !slices.Contains(r.SinkIDs, sinks[i].ID) {
			r.SinkIDs, p.To = append(r.SinkIDs, sinks[i].ID), append(p.To, sinks[i].Name)
		}
	}
	if err := notify.ValidateRoute(r); err != nil {
		return nil, t, err
	}
	matches, err := m.Matcher()
	if err != nil {
		return nil, t, err
	}
	note := t.Note
	q.try(p, &t, models.FilterCriteria{Severities: upTo(least)}, matches)
	if stops != "" {
		t.Note += fmt.Sprintf(" It comes last, and what the rule %q matches does not reach it.", q.text("", stops, 200))
	}
	t.Note = strings.TrimSpace(note + " " + t.Note)
	return p, t, nil
}

func (q *question) filter(in FilterProposal) (*Proposal, Tried, error) {
	var t Tried
	about, err := q.about(in.About, nil)
	if err != nil {
		return nil, t, err
	}
	c, err := q.criteria(Filter{Query: in.Query, Mode: in.Mode, Severity: in.Severity, Host: in.Host, App: in.App, Source: in.Source})
	if err != nil {
		return nil, t, err
	}
	if len(c.Severities) == 0 && strings.TrimSpace(c.Search) == "" && c.Hostname == "" && c.AppName == "" && c.SourceIP == "" {
		return nil, t, errors.New("it would keep every message: give at least one condition")
	}
	if c.SearchMode == "" {
		c.SearchMode = search.ModeText
	}
	p := &Proposal{About: about, Filter: &c}
	if q.history() == nil {
		got := q.src.QueryMessages(models.QueryOptions{Filter: c, Page: 1, PageSize: examplesOf, SortField: "timestamp", SortDir: "desc"})
		p.Tried, p.Matched = true, got.Total
		for i := range got.Messages {
			t.Examples = append(t.Examples, q.example(&got.Messages[i]))
		}
		if got.Total == 0 {
			t.Note = "It keeps no message of the history: say so."
		}
	}
	return p, t, nil
}

func (q *question) sourceRule(in SourceProposal) (*Proposal, Tried, error) {
	var t Tried
	if q.src.IsEncryptionLocked() {
		return nil, t, ErrLocked
	}
	rules := q.src.GetSourceRules()
	var taken []string
	for _, r := range rules {
		taken = append(taken, r.Name)
	}
	about, err := q.about(in.About, taken)
	if err != nil {
		return nil, t, err
	}
	r := models.SourceRule{
		Name: about.Name, Enabled: true, Hostname: strings.TrimSpace(q.real(in.Hostname)), HostnameFromSource: in.HostnameFromSource, NoHostname: in.NoHostname,
		AppName: strings.TrimSpace(q.real(in.AppName)), ArrivalTime: in.ArrivalTime, LevelFrom: in.LevelFrom, Encoding: strings.ToLower(in.Encoding),
		Format: models.ImportFormat{
			Mode: models.ImportMode(in.Format), Pattern: q.realPattern(in.Pattern, true), TimeLayout: in.TimeLayout, Timezone: in.Timezone,
			JSONTime: in.JSONTime, JSONLevel: in.JSONLevel, JSONMessage: in.JSONMessage, JSONHost: in.JSONHost, JSONApp: in.JSONApp,
		},
	}
	if r.Format.Mode == "" {
		r.Format.Mode = models.ImportAuto
	}
	if r.Format.Pattern != "" && r.Format.Mode != models.ImportCustom {
		return nil, t, errors.New("pattern is for the format custom; what the message contains is said in contains")
	}
	named := 0
	for _, is := range []bool{r.Hostname != "", r.HostnameFromSource, r.NoHostname} {
		if is {
			named++
		}
	}
	if named > 1 {
		return nil, t, errors.New("give one of hostname, hostnameFromSource and noHostname")
	}
	if r.Match.Sources, err = q.addresses(in.Sources); err != nil {
		return nil, t, err
	}
	if r.Match.Hostnames, err = q.globs(in.Hosts); err != nil {
		return nil, t, err
	}
	if r.Match.AppNames, err = q.globs(in.Apps); err != nil {
		return nil, t, err
	}
	r.Match.Pattern = strings.TrimSpace(q.realPattern(in.Contains, true))
	if err := sources.Compile(r); err != nil {
		return nil, t, err
	}

	p := &Proposal{About: about, Source: &r}
	f := models.FilterCriteria{}
	if len(r.Match.Sources) == 1 {
		f.SourceIP = r.Match.Sources[0]
	}
	var got []models.SyslogMessage
	if got, p.Tried = q.latest(f); len(got) == 0 {
		return p, t, nil
	}
	var samples []models.SourceSample
	for _, m := range got {
		// An imported line was not read from the network, and no rule reads it.
		if m.Protocol != "file" {
			samples = append(samples, models.SourceSample{Raw: m.RawMessage, SourceIP: m.SourceIP, Protocol: m.Protocol})
		}
	}
	p.Looked = len(samples)
	trials, err := sources.Try(r, samples, nil)
	if err != nil {
		return nil, t, err
	}
	var matched []models.SourceSample
	for i, trial := range trials {
		if !trial.Matched {
			continue
		}
		matched = append(matched, samples[i])
		if len(t.Examples) < examplesOf {
			one := q.example(&trial.After)
			one.Raw = q.text(trial.Before.Hostname, samples[i].Raw, 600)
			t.Examples = append(t.Examples, one)
		}
	}
	p.Matched = len(matched)
	if p.Looked > 0 && p.Matched == 0 {
		return nil, t, fmt.Errorf("none of the %d latest messages matches it, so it was not shown: check which messages it is for", p.Looked)
	}
	// The first rule that matches applies, and a new one is the last.
	for _, other := range rules {
		if !other.Enabled || len(matched) == 0 {
			continue
		}
		before, err := sources.Try(other, matched, nil)
		if err != nil {
			continue
		}
		if !slices.ContainsFunc(before, func(t models.SourceTrial) bool { return !t.Matched }) {
			return nil, t, fmt.Errorf("the rule %q reads these messages already, and the first that matches applies: the person has to change that one, in Settings > Sources", q.text("", other.Name, 200))
		}
	}
	return p, t, nil
}
