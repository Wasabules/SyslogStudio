package native

import (
	"log/slog"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"SyslogStudio/internal/models"
)

// notifier is the desktop's notifications.
type notifier interface {
	Notify(title, body string) error
}

// activateWindow brings the window to the front when a notification is
// clicked, where the system says so.
var activateWindow atomic.Pointer[func()]

// bell says on the desktop that an alert fired. It works on a goroutine of its
// own and not in a frame: a window hidden draws none, and that is exactly when
// a notification is for.
type bell struct {
	// on is the settings' "system notifications".
	on atomic.Bool
	in chan models.AlertEvent
}

// bellHolds is how many alerts wait for a slow desktop before more are left
// out: they are all in the alert history, and a storm of them on the screen
// helps nobody.
const bellHolds = 32

func (b *bell) start(out notifier) {
	b.in = make(chan models.AlertEvent, bellHolds)
	go func() {
		for e := range b.in {
			title, body := notificationOf(e)
			if err := out.Notify(title, body); err != nil {
				slog.Warn("the desktop was not notified of an alert", "error", err)
			}
		}
	}()
}

// ring never waits.
func (b *bell) ring(events []models.AlertEvent) {
	if b.in == nil || !b.on.Load() {
		return
	}
	for _, e := range events {
		select {
		case b.in <- e:
		default:
			return
		}
	}
}

var severityMarks = map[string]string{
	"Emergency": "\U0001F6A8", "Alert": "\u26A0\uFE0F", "Critical": "\U0001F525", "Error": "\u274C",
	"Warning": "\u26A0\uFE0F", "Notice": "\u2139\uFE0F", "Info": "\u2139\uFE0F", "Debug": "\U0001F41B",
}

// notificationOf is formatNotification (events.ts).
func notificationOf(e models.AlertEvent) (title, body string) {
	mark, ok := severityMarks[e.Severity]
	if !ok {
		mark = "\U0001F514"
	}
	host := notified(e.Hostname)
	if host == "" {
		host = "unknown host"
	}
	return mark + " " + notified(e.RuleName), notified(e.Severity) + " on " + host + "\n" + notified(e.Message)
}

// notifiedMost bounds each field, so that one oversized host name or message
// cannot fill the notification.
const notifiedMost = 120

// notified is sanitizeNotificationText (events.ts): what the network wrote,
// harmless to a desktop that builds its notification out of it. Windows' is an
// XML document with the text in CDATA sections and no escaping, so "]]>" would
// end one: an attacker's message could silence the very alert it triggers, or
// add to it.
func notified(s string) string {
	s = strings.ReplaceAll(s, "]]>", "]] >")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > notifiedMost {
		return string(r[:notifiedMost-3]) + "..."
	}
	return s
}
