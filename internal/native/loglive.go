package native

import (
	"reflect"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/search"
)

// liveMax is how many messages the live view holds, as the webview's does.
const liveMax = 10000

// liveBuffer is the messages received, the oldest first, up to liveMax. It
// belongs to the goroutine that draws; what is taken from it is not changed
// afterwards, so another may read it.
type liveBuffer struct {
	msgs []*models.SyslogMessage
	// first is the place msgs[0] has among all the messages ever received.
	first uint64
}

// end is how many messages were ever received.
func (b *liveBuffer) end() uint64 { return b.first + uint64(len(b.msgs)) }

func (b *liveBuffer) add(batch []models.SyslogMessage) {
	for i := range batch {
		b.msgs = append(b.msgs, &batch[i])
	}
	if over := len(b.msgs) - liveMax; over > 0 {
		// The slots let go stay as they are, for whoever still reads them:
		// append leaves them behind when it next makes room.
		b.msgs = b.msgs[over:]
		b.first += uint64(over)
	}
}

// start puts what the application held before the window asked in front of
// what the window received since, which the application's answer may hold too.
func (b *liveBuffer) start(held []models.SyslogMessage) {
	seen := make(map[string]bool, len(held))
	for i := range held {
		seen[held[i].ID] = true
	}
	since := b.msgs
	*b = liveBuffer{}
	b.add(held)
	for _, m := range since {
		if !seen[m.ID] {
			b.add([]models.SyslogMessage{*m})
		}
	}
}

// liveQuery is what the live view is asked to show.
type liveQuery struct {
	filter models.FilterCriteria
	sort   string // a column, "" for the order of arrival
	desc   bool
	group  string // a field, "" for none
}

// liveView is the messages of the buffer a filter keeps. A search costs
// microseconds a message, and ten thousand of them many frames, several times
// a second under a sustained flow: only the messages it has not been put to
// are read. It is not for the goroutine that draws, which hands it from one
// goroutine to the next.
type liveView struct {
	made    bool
	asked   models.FilterCriteria
	filter  search.Filter
	matched []*models.SyslogMessage
	places  []uint64 // of each, among all the messages ever received
	next    uint64   // the first the filter was not put to
}

// liveResult is what the live view shows; not changed once made.
type liveResult struct {
	msgs   []*models.SyslogMessage
	groups []search.Group
}

// build is what q shows of msgs, the first of which is at place first.
func (v *liveView) build(msgs []*models.SyslogMessage, first uint64, q liveQuery) liveResult {
	end := first + uint64(len(msgs))
	if !v.made || v.next > end || !reflect.DeepEqual(q.filter, v.asked) {
		*v = liveView{made: true, asked: q.filter, filter: search.CompileFilter(q.filter), next: first}
	}
	gone := 0
	for gone < len(v.places) && v.places[gone] < first {
		gone++
	}
	v.matched, v.places = v.matched[gone:], v.places[gone:]
	for at := max(v.next, first); at < end; at++ {
		if m := msgs[at-first]; v.filter.Match(*m) {
			v.matched, v.places = append(v.matched, m), append(v.places, at)
		}
	}
	v.next = end

	out := liveResult{msgs: v.matched[:len(v.matched):len(v.matched)]}
	if q.sort != "" {
		out.msgs = search.Sort(out.msgs, q.sort, q.desc)
	}
	if q.group != "" {
		out.groups = search.Groups(out.msgs, q.group)
	}
	return out
}
