package search

import (
	"cmp"
	"slices"
	"strings"

	"SyslogStudio/internal/models"
)

// The order messages are shown in, as the history's SQL gives it
// (storage/query.go) and the webview repeats it (lib/search.ts); the three are
// held to testdata/filters.json.

// compareText is SQLite's NOCASE: bytes, the ASCII letters folded.
func compareText(a, b string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return cmp.Compare(x, y)
		}
	}
	return cmp.Compare(len(a), len(b))
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// compareID puts numbers first, as numbers, then text.
func compareID(a, b string) int {
	na, nb := isNumber(a), isNumber(b)
	if na != nb {
		if na {
			return -1
		}
		return 1
	}
	if na {
		// As numbers, at any length: fewer digits is smaller.
		x, y := strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if c := cmp.Compare(len(x), len(y)); c != 0 {
			return c
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return compareText(a, b)
}

// compareBy orders two messages by a column, as the history's ORDER BY does; a
// column it does not know orders nothing.
func compareBy(field string, a, b *models.SyslogMessage) int {
	switch field {
	case "timestamp":
		return a.Timestamp.Compare(b.Timestamp)
	case "receivedAt":
		return a.ReceivedAt.Compare(b.ReceivedAt)
	case "severity":
		return cmp.Compare(a.Severity, b.Severity)
	case "facility":
		return cmp.Compare(a.Facility, b.Facility)
	case "version":
		return cmp.Compare(a.Version, b.Version)
	case "hostname":
		return compareText(a.Hostname, b.Hostname)
	case "appName":
		return compareText(a.AppName, b.AppName)
	case "sourceIP":
		return compareText(a.SourceIP, b.SourceIP)
	case "protocol":
		return compareText(a.Protocol, b.Protocol)
	case "message":
		return compareText(a.Message, b.Message)
	case "procID":
		return compareID(a.ProcID, b.ProcID)
	case "msgID":
		return compareID(a.MsgID, b.MsgID)
	}
	return 0
}

// Sort is messages in order of arrival sorted by a column, as the history
// sorts it: ties keep their order of arrival, in the same direction. The slice
// given is left as it is, and returned when the field is no column.
func Sort(msgs []*models.SyslogMessage, field string, desc bool) []*models.SyslogMessage {
	if !Sortable(field) {
		return msgs
	}
	out := slices.Clone(msgs)
	if desc {
		slices.Reverse(out)
		slices.SortStableFunc(out, func(a, b *models.SyslogMessage) int { return compareBy(field, b, a) })
		return out
	}
	slices.SortStableFunc(out, func(a, b *models.SyslogMessage) int { return compareBy(field, a, b) })
	return out
}

// Sortable reports whether messages are sorted by a field.
func Sortable(field string) bool {
	switch field {
	case "timestamp", "receivedAt", "severity", "facility", "version", "hostname",
		"appName", "sourceIP", "protocol", "message", "procID", "msgID":
		return true
	}
	return false
}

// Group is the messages that share the value of a field.
type Group struct {
	Key      string
	Messages []*models.SyslogMessage
}

// Groups is messages grouped by a field, as the history groups them: the
// biggest first, then by name.
func Groups(msgs []*models.SyslogMessage, field string) []Group {
	at := map[string]int{}
	var groups []Group
	for _, m := range msgs {
		key := GroupKey(*m, field)
		i, ok := at[key]
		if !ok {
			i = len(groups)
			at[key] = i
			groups = append(groups, Group{Key: key})
		}
		groups[i].Messages = append(groups[i].Messages, m)
	}
	slices.SortFunc(groups, func(a, b Group) int {
		return cmp.Or(cmp.Compare(len(b.Messages), len(a.Messages)), compareText(a.Key, b.Key), cmp.Compare(a.Key, b.Key))
	})
	return groups
}
