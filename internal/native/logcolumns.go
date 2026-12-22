package native

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/search"

	"gioui.org/unit"
)

// logColumn is a column of the log list, as lib/columns.ts and LogViewer.svelte
// describe it: the name the preferences keep, the field it sorts by, its title.
type logColumn struct {
	key, sort, title string
	width            unit.Dp // unless the person dragged it; 0 takes what is left
	mono             bool
}

// logColumns are the columns in the order they come in, DEFAULT_ORDER.
var logColumns = []logColumn{
	{key: "severity", sort: "severity", title: "log.severity", width: 80},
	{key: "timestamp", sort: "timestamp", title: "log.timestamp", width: 140, mono: true},
	{key: "received", sort: "receivedAt", title: "log.received", width: 140, mono: true},
	{key: "protocol", sort: "protocol", title: "log.proto", width: 40},
	{key: "source", sort: "sourceIP", title: "log.source", width: 110, mono: true},
	{key: "hostname", sort: "hostname", title: "log.hostname", width: 110},
	{key: "app", sort: "appName", title: "log.app", width: 100},
	{key: "procID", sort: "procID", title: "log.procID", width: 70, mono: true},
	{key: "facility", sort: "facility", title: "log.facility", width: 90},
	{key: "msgID", sort: "msgID", title: "log.msgID", width: 90},
	{key: "version", sort: "version", title: "log.version", width: 50, mono: true},
	{key: "message", sort: "message", title: "log.message"},
}

const (
	colSeverity = iota
	colTimestamp
	colReceived
	colProtocol
	colSource
	colHostname
	colApp
	colProcID
	colFacility
	colMsgID
	colVersion
	colMessage
	columnCount
)

// hiddenAtFirst are the columns not shown until asked for, DEFAULT_HIDDEN.
var hiddenAtFirst = []int{colReceived, colProcID, colFacility, colMsgID, colVersion}

const (
	minColumn, maxColumn       = 36, 900
	detailAtFirst              = 350
	minDetail, maxDetail       = 240, 1200
	leftBesideDetail           = 360
	savedFiltersMax            = 50
	messagesPerPage, groupPage = 200, 500
)

// columnChoice is what a person made of the columns, kept in the preferences
// the webview reads and writes the same way.
type columnChoice struct {
	width  [columnCount]unit.Dp
	hidden [columnCount]bool
	order  []int
}

func columnsAtFirst() columnChoice {
	var c columnChoice
	for i, col := range logColumns {
		c.width[i] = col.width
		c.order = append(c.order, i)
	}
	for _, i := range hiddenAtFirst {
		c.hidden[i] = true
	}
	return c
}

func columnNamed(key string) int {
	return slices.IndexFunc(logColumns, func(c logColumn) bool { return c.key == key })
}

// readColumns is the choice the preferences hold. What is not as this version
// writes it is passed over: another may have written it, or a hand.
func readColumns(prefs map[string]string) columnChoice {
	c := columnsAtFirst()
	var widths map[string]any
	if json.Unmarshal([]byte(prefs["columns"]), &widths) == nil {
		for key, w := range widths {
			if i := columnNamed(key); i >= 0 && i != colMessage {
				if px, ok := w.(float64); ok {
					c.width[i] = clampColumn(unit.Dp(px))
				}
			}
		}
	}
	var keys []string
	if json.Unmarshal([]byte(prefs["columns-hidden"]), &keys) == nil && keys != nil {
		c.hidden = [columnCount]bool{}
		for _, key := range keys {
			if i := columnNamed(key); i >= 0 {
				c.hidden[i] = true
			}
		}
		if c.shown() == 0 {
			c.hidden[colMessage] = false
		}
	}
	keys = nil
	if json.Unmarshal([]byte(prefs["column-order"]), &keys) == nil {
		var order []int
		for _, key := range keys {
			if i := columnNamed(key); i >= 0 && !slices.Contains(order, i) {
				order = append(order, i)
			}
		}
		// A column this version has and that one had not goes last.
		for i := range logColumns {
			if !slices.Contains(order, i) {
				order = append(order, i)
			}
		}
		c.order = order
	}
	return c
}

func clampColumn(w unit.Dp) unit.Dp { return max(minColumn, min(maxColumn, unit.Dp(int(w+0.5)))) }

func (c *columnChoice) shown() int {
	n := 0
	for _, h := range c.hidden {
		if !h {
			n++
		}
	}
	return n
}

// toggle shows or hides a column; the last one shown stays.
func (c *columnChoice) toggle(i int) {
	if c.hidden[i] || c.shown() > 1 {
		c.hidden[i] = !c.hidden[i]
	}
}

func (c *columnChoice) widthsText() string {
	widths := map[string]int{}
	for i, col := range logColumns {
		if i != colMessage {
			widths[col.key] = int(c.width[i])
		}
	}
	return jsonOf(widths)
}

func (c *columnChoice) hiddenText() string {
	keys := []string{}
	for i, h := range c.hidden {
		if h {
			keys = append(keys, logColumns[i].key)
		}
	}
	return jsonOf(keys)
}

func (c *columnChoice) orderText() string {
	keys := []string{}
	for _, i := range c.order {
		keys = append(keys, logColumns[i].key)
	}
	return jsonOf(keys)
}

// jsonOf is v as JSON, for what always can be.
func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("native: " + err.Error())
	}
	return string(b)
}

// table is the choice as the kit's table takes it.
func (c *columnChoice) table(title func(i int) string) []kit.TableColumn {
	cols := make([]kit.TableColumn, len(logColumns))
	for i, col := range logColumns {
		cols[i] = kit.TableColumn{Title: title(i), Width: c.width[i], Mono: col.mono, Hidden: c.hidden[i], Resize: i != colMessage}
	}
	cols[colMessage].Width, cols[colMessage].Grow = 200, 1
	return cols
}

// readDetailWidth is how wide the detail was left.
func readDetailWidth(prefs map[string]string) unit.Dp {
	px, err := strconv.ParseFloat(prefs["detail-width"], 32)
	if err != nil {
		return detailAtFirst
	}
	return max(minDetail, min(maxDetail, unit.Dp(px)))
}

// readZone is the time zone the messages are shown in, and its name as an
// export is told it: "" for the machine's own.
func readZone(prefs map[string]string) (*time.Location, string) {
	var p struct{ Mode, Zone string }
	if json.Unmarshal([]byte(prefs["timezone"]), &p) != nil {
		return time.Local, ""
	}
	switch p.Mode {
	case "utc":
		return time.UTC, "UTC"
	case "manual":
		if loc, err := time.LoadLocation(p.Zone); err == nil && p.Zone != "" {
			return loc, p.Zone
		}
	}
	return time.Local, ""
}

// readZoneChoice is the same preference as the settings show it: automatic, UTC
// or a zone chosen by hand, and which.
func readZoneChoice(prefs map[string]string) (mode, zone string) {
	var p struct{ Mode, Zone string }
	_ = json.Unmarshal([]byte(prefs["timezone"]), &p) // Never chosen, or not readable: automatic.
	if _, err := time.LoadLocation(p.Zone); err != nil {
		p.Zone = ""
	}
	if p.Mode != "utc" && (p.Mode != "manual" || p.Zone == "") {
		p.Mode = "auto"
	}
	return p.Mode, p.Zone
}

// savedFilter is a filter given a name, as lib/savedFilters.ts keeps it.
type savedFilter struct {
	ID       string                `json:"id"`
	Name     string                `json:"name"`
	Criteria models.FilterCriteria `json:"criteria"`
}

func readSavedFilters(prefs map[string]string) []savedFilter {
	var raw []json.RawMessage
	if json.Unmarshal([]byte(prefs["saved-filters"]), &raw) != nil {
		return nil
	}
	var out []savedFilter
	for _, r := range raw {
		var f savedFilter
		if json.Unmarshal(r, &f) == nil && f.ID != "" && f.Name != "" && len(out) < savedFiltersMax {
			out = append(out, f)
		}
	}
	return out
}

// savedText is the filters as the webview writes them, every field there: it
// reads the length of a filter's severities without asking whether it has any.
func savedText(filters []savedFilter) string {
	type criteria struct {
		Severities []int  `json:"severities"`
		Facilities []int  `json:"facilities"`
		Hostname   string `json:"hostname"`
		AppName    string `json:"appName"`
		SourceIP   string `json:"sourceIP"`
		Search     string `json:"search"`
		SearchMode string `json:"searchMode"`
		DateFrom   string `json:"dateFrom"`
		DateTo     string `json:"dateTo"`
	}
	type entry struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Criteria criteria `json:"criteria"`
	}
	out := []entry{}
	for _, f := range filters {
		c := f.Criteria
		out = append(out, entry{f.ID, f.Name, criteria{
			append([]int{}, c.Severities...), append([]int{}, c.Facilities...), c.Hostname, c.AppName, c.SourceIP,
			c.Search, cmp.Or(c.SearchMode, search.ModeText), c.DateFrom, c.DateTo,
		}})
	}
	return jsonOf(out)
}

func sameFilter(a, b models.FilterCriteria) bool { return jsonOf(a) == jsonOf(b) }

// emptyFilter says whether a filter keeps everything.
func emptyFilter(f models.FilterCriteria) bool {
	f.SearchMode = ""
	return sameFilter(f, models.FilterCriteria{})
}
