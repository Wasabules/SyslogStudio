package agent

import "time"

// The tools' names, which are also the questions' over the channel.
const (
	ToolStatus   = "status"
	ToolSearch   = "log_search"
	ToolGroups   = "log_groups"
	ToolTimeline = "log_timeline"
	ToolDevices  = "devices"
	ToolAlerts   = "alerts"
	ToolRouting  = "routing"
)

// Filter is which messages a question is about. Its descriptions are what the
// agent is told of each field.
type Filter struct {
	Query    string `json:"query,omitempty" jsonschema:"words the message must contain, in any order; \"quoted words\" follow each other, and a word ending in * is a beginning"`
	Mode     string `json:"mode,omitempty" jsonschema:"how query is read: text (the default), fts (AND, OR, NOT, NEAR, brackets) or regex (a Go regular expression over the message, much slower: narrow the period first)"`
	Severity string `json:"severity,omitempty" jsonschema:"the least urgent severity to keep, with everything more urgent: emergency, alert, critical, error, warning, notice, info or debug"`
	Host     string `json:"host,omitempty" jsonschema:"text the hostname contains"`
	App      string `json:"app,omitempty" jsonschema:"text the application name contains"`
	Source   string `json:"source,omitempty" jsonschema:"the address the message came from: an IP address, a range such as 10.0.0.0/8, or a pattern with *"`
	From     string `json:"from,omitempty" jsonschema:"start of the period, included: an RFC 3339 time, or how long ago, such as 30m, 6h or 7d"`
	To       string `json:"to,omitempty" jsonschema:"end of the period, excluded: an RFC 3339 time, or how long ago; now when left out"`
}

// Nothing is the input of a question that takes none.
type Nothing struct{}

// Status is how the receiver is.
type Status struct {
	Version           string           `json:"version"`
	Now               time.Time        `json:"now" jsonschema:"the time on the machine SyslogStudio runs on"`
	Receiving         bool             `json:"receiving"`
	Listeners         []Listener       `json:"listeners"`
	Error             string           `json:"error,omitempty"`
	MessagesPerSecond float64          `json:"messagesPerSecond"`
	SinceStart        int64            `json:"sinceStart" jsonschema:"messages received since SyslogStudio started"`
	BySeverity        map[string]int64 `json:"bySeverity,omitempty" jsonschema:"those, by severity"`
	Locked            bool             `json:"locked" jsonschema:"the history is encrypted and waits for its password: nothing in it can be read"`
	Stored            int64            `json:"stored" jsonschema:"messages in the history, which the other tools read"`
	Oldest            string           `json:"oldest,omitempty" jsonschema:"the time of the oldest"`
	Dropped           int64            `json:"dropped,omitempty" jsonschema:"messages received that could not be written, and are lost"`
	Masked            bool             `json:"masked" jsonschema:"addresses, hostnames and users are stand-ins"`
}

// Listener is a port messages arrive on.
type Listener struct {
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Listening bool   `json:"listening"`
}

// Search asks for messages.
type Search struct {
	Filter
	Limit       int  `json:"limit,omitempty" jsonschema:"messages in a page: 30 when left out, 100 at most"`
	Page        int  `json:"page,omitempty" jsonschema:"which page, from 1"`
	OldestFirst bool `json:"oldestFirst,omitempty" jsonschema:"the oldest first; the newest are otherwise"`
	Raw         bool `json:"raw,omitempty" jsonschema:"also the message as it arrived, and its structured data"`
}

// Messages is a page of them.
type Messages struct {
	Total    int       `json:"total" jsonschema:"messages the filter keeps, on every page"`
	Page     int       `json:"page"`
	More     bool      `json:"more" jsonschema:"there is another page"`
	Messages []Message `json:"messages"`
}

// Message is one of them. Everything in it but the times and the source was
// written by whoever sent it.
type Message struct {
	Time       time.Time `json:"time" jsonschema:"when the device says it was written"`
	Received   time.Time `json:"received"`
	Severity   string    `json:"severity"`
	Facility   string    `json:"facility"`
	Host       string    `json:"host,omitempty"`
	App        string    `json:"app,omitempty"`
	ProcID     string    `json:"procId,omitempty"`
	MsgID      string    `json:"msgId,omitempty"`
	Source     string    `json:"source,omitempty"`
	Protocol   string    `json:"protocol,omitempty"`
	Text       string    `json:"text"`
	Raw        string    `json:"raw,omitempty"`
	Structured string    `json:"structured,omitempty"`
}

// Group asks how many messages there are of each host, application, address
// or severity.
type Group struct {
	Filter
	By    string `json:"by" jsonschema:"what to count by: severity, host, app or source"`
	Limit int    `json:"limit,omitempty" jsonschema:"how many of the biggest: 30 when left out, 200 at most"`
}

// Groups is the biggest of them.
type Groups struct {
	Total    int     `json:"total" jsonschema:"messages counted"`
	Distinct int     `json:"distinct" jsonschema:"different values, listed or not"`
	Groups   []Count `json:"groups"`
}

// Count is one group; Key is empty for the messages that have none.
type Count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// Timeline asks how many messages there were over a period.
type Timeline struct {
	Filter
	Steps int `json:"steps,omitempty" jsonschema:"how many parts the period is cut in: 12 when left out, 24 at most"`
}

// Steps is that period, cut in parts of one length.
type Steps struct {
	Total int    `json:"total"`
	Steps []Step `json:"steps"`
}

// Step is one part.
type Step struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Count int       `json:"count"`
}

// DeviceSearch asks which devices messages arrive from.
type DeviceSearch struct {
	Search string `json:"search,omitempty" jsonschema:"only those whose address or hostname contains this"`
	Silent string `json:"silent,omitempty" jsonschema:"only those not heard from for this long, such as 15m or 2h"`
	Limit  int    `json:"limit,omitempty" jsonschema:"how many: 50 when left out, 200 at most"`
}

// Devices are they, those heard from last first.
type Devices struct {
	Total   int      `json:"total"`
	Devices []Device `json:"devices"`
}

// Device is an address messages arrived from since SyslogStudio started.
type Device struct {
	Address   string    `json:"address"`
	Hostnames []string  `json:"hostnames,omitempty" jsonschema:"the names in its messages; several behind one address is a relay"`
	App       string    `json:"app,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Messages  int64     `json:"messages"`
	PerMinute int64     `json:"perMinute" jsonschema:"those of the last minute"`
	// NonStandard is how many had a header that is not the RFCs'.
	NonStandard int64  `json:"nonStandard,omitempty" jsonschema:"messages whose header is not that of RFC 3164 or RFC 5424"`
	ReadBy      string `json:"readBy,omitempty" jsonschema:"the source rule that reads its messages"`
}

// AlertSearch asks for the alerts.
type AlertSearch struct {
	Limit int `json:"limit,omitempty" jsonschema:"how many of the latest alerts: 30 when left out, 100 at most"`
}

// Alerts are the rules, and what they raised lately, the newest first.
type Alerts struct {
	Rules  []AlertRule  `json:"rules"`
	Total  int          `json:"total" jsonschema:"alerts kept, listed or not"`
	Raised []AlertEvent `json:"raised"`
}

// AlertRule is what raises an alert.
type AlertRule struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Severity string `json:"severity" jsonschema:"the least urgent severity it looks at"`
	Pattern  string `json:"pattern,omitempty"`
	Regex    bool   `json:"regex,omitempty"`
	Host     string `json:"host,omitempty"`
	App      string `json:"app,omitempty"`
	Cooldown int    `json:"cooldownSeconds,omitempty"`
}

// AlertEvent is an alert raised.
type AlertEvent struct {
	Time     time.Time `json:"time"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Host     string    `json:"host,omitempty"`
	Text     string    `json:"text"`
}

// Routing is where messages are sent on, and how that goes. An address is not
// said of a destination: a webhook's is often its password.
type Routing struct {
	Routes       []Route       `json:"routes"`
	Destinations []Destination `json:"destinations"`
	Matched      int64         `json:"matched"`
	Delivered    int64         `json:"delivered"`
	Failed       int64         `json:"failed"`
	Dropped      int64         `json:"dropped" jsonschema:"not sent because the queue was full"`
	Looped       int64         `json:"looped" jsonschema:"not sent because they had been relayed already: a loop in the configuration"`
	Blocked      int64         `json:"blocked" jsonschema:"not sent because the destination was cut off for its rate"`
	Failures     []Failure     `json:"failures" jsonschema:"the latest deliveries that failed"`
}

// Route is which messages go where.
type Route struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Destinations []string `json:"destinations"`
	Stop         bool     `json:"stop" jsonschema:"what it matches is not offered to the routes after it"`
}

// Destination is where messages are sent.
type Destination struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
	CutOff  bool   `json:"cutOff" jsonschema:"cut off for sending too much"`
}

// Failure is a delivery that failed.
type Failure struct {
	Time        time.Time `json:"time"`
	Destination string    `json:"destination"`
	Attempts    int       `json:"attempts"`
	Error       string    `json:"error"`
}
