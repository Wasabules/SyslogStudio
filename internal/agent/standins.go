package agent

import (
	"sync"

	"SyslogStudio/internal/anonymize"
)

// standIns are the names given in the place of the real ones, for as long as
// the process runs. Each call holds them for itself alone, not for a whole
// question: the window reads them while it draws.
type standIns struct {
	mu sync.Mutex
	m  *anonymize.Mapping
}

func (s *standIns) with(f func(*anonymize.Mapping) string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = anonymize.New()
	}
	return f(s.m)
}

func (s *standIns) IP(v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.IP(v) })
}

func (s *standIns) MAC(v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.MAC(v) })
}

func (s *standIns) Host(v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.Host(v) })
}

func (s *standIns) TextFrom(host, v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.TextFrom(host, v) })
}

func (s *standIns) Real(v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.Real(v) })
}

func (s *standIns) RealPattern(v string) string {
	return s.with(func(m *anonymize.Mapping) string { return m.RealPattern(v) })
}

// Hide is what a person writes to an agent that reads stand-ins, with its
// real names replaced: those already given one, those of hosts, and what
// looks like an address or a user.
func (a *Answerer) Hide(text string, hosts ...string) string {
	return a.masks.with(func(m *anonymize.Mapping) string {
		for _, h := range hosts {
			text = m.TextFrom(h, text)
		}
		return m.Text(m.Known(text))
	})
}

// Reveal is what such an agent writes with the real names put back, for the
// person who knows them.
func (a *Answerer) Reveal(text string) string { return a.masks.Real(text) }
