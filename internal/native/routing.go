package native

import (
	"cmp"
	"net"
	"slices"
	"strconv"
	"strings"

	"gioui.org/layout"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/notify"
)

// deliveriesKept is how many deliveries the page holds, and deliveriesShown
// how many of them it lists, as the webview does.
const (
	deliveriesKept  = 500
	deliveriesShown = 100
)

// routingPage is Notify.svelte: where messages are sent, which ones, and what
// became of them.
type routingPage struct {
	list   widget.List
	f      form
	routes []notify.Route
	sinks  []notify.SinkConfig
	log    []notify.DeliveryEntry
	// since is what was delivered since the log was asked for.
	since   []notify.DeliveryEntry
	stats   notify.Stats
	inClear bool
	busy    bool

	sink  *sinkEditor
	route *routeEditor
}

func (p *routingPage) enter(u *ui) {
	p.since = nil
	read(u, func() (r routingPage) {
		r.routes, r.sinks, r.log = u.app.GetNotifyRoutes(), u.app.GetNotifySinks(), u.app.GetNotifyLog()
		r.stats, r.inClear = u.app.GetNotifyStats(), u.app.AreSinkCredentialsUnencrypted()
		return r
	}, func(r routingPage) {
		p.routes, p.sinks, p.log, p.stats, p.inClear = r.routes, r.sinks, joined(r.log, p.since, deliveryKey), r.stats, r.inClear
		slices.SortStableFunc(p.routes, func(a, b notify.Route) int { return cmp.Compare(a.Priority, b.Priority) })
	})
}

// delivered takes a delivery as it is made.
func (p *routingPage) delivered(u *ui, e notify.DeliveryEntry) {
	p.log = lastOf(append(p.log, e), deliveriesKept)
	p.since = lastOf(append(p.since, e), deliveriesKept)
	if u.page == pageRouting {
		ask(u, u.app.GetNotifyStats, func(s notify.Stats) { p.stats = s })
	}
}

// deliveryKey tells a delivery from the others, which carry no number.
func deliveryKey(e notify.DeliveryEntry) string {
	return strconv.FormatInt(e.Time.UnixNano(), 10) + " " + e.SinkID + " " + e.Target + " " + e.Subject
}

// change has the application do something, then shows what there is.
func (p *routingPage) change(u *ui, work func() error, done func()) {
	p.busy = true
	u.save(work, func(err error) {
		p.busy = false
		if err != nil {
			u.say(err.Error(), kit.StateBad)
			return
		}
		if done != nil {
			done()
		}
		p.enter(u)
	})
}

func (p *routingPage) layout(gtx C, u *ui) D {
	p.f.begin()
	parts := []layout.Widget{
		column(4, u.th.Label(16, u.th.C.Text, u.tr.T("notify.title")).Bold().Layout, u.hint(u.tr.T("notify.subtitle"))),
		p.counters(u),
		orNil(p.inClear, u.note(kit.StateWarn, u.tr.T("notify.credentialsInClear"))),
	}
	parts = append(parts, p.destinations(u)...)
	parts = append(parts, p.rules(u)...)
	parts = append(parts, p.deliveries(u)...)
	return u.scrolled(gtx, &p.list, 6, parts)
}

func (p *routingPage) counters(u *ui) layout.Widget {
	c := u.th.C
	count := func(key string, n int64, bad bool, hint string) layout.Widget {
		col := c.Text
		if bad && n > 0 {
			col = c.Bad
		}
		w := line(5, u.th.Label(12, c.Muted, u.tr.T(key)).Layout, u.th.Label(12, col, u.number(int(n))).Bold().Layout)
		if hint == "" {
			return w
		}
		return orNil(n > 0, u.tipped(member(&p.f.tips, key), u.tr.T(hint), w))
	}
	s := p.stats
	return line(18,
		count("notify.matched", s.Matched, false, ""),
		count("notify.delivered", s.Delivered, false, ""),
		count("notify.failed", s.Failed, true, ""),
		orNil(s.Dropped > 0, count("notify.dropped", s.Dropped, true, "")),
		count("notify.blocked", s.Blocked, true, "notify.blockedHint"),
		count("notify.looped", s.Looped, true, "notify.loopedHint"),
	)
}

// row is a destination's or a rule's card, faded when it is off.
func (p *routingPage) row(u *ui, id string, on bool, about []layout.Widget, edit, remove func()) layout.Widget {
	return u.card(ends(faded(!on, line(8, about...)), line(4,
		p.f.small(u, "edit."+id, kit.Ghost, u.tr.T("notify.edit"), p.busy, edit),
		p.f.small(u, "delete."+id, kit.Ghost, u.tr.T("notify.delete"), p.busy, remove))))
}

// faded is w half there: something that is off.
func faded(is bool, w layout.Widget) layout.Widget {
	return func(gtx C) D {
		if is {
			defer paint.PushOpacity(gtx.Ops, 0.5).Pop()
		}
		return w(gtx)
	}
}

func (p *routingPage) destinations(u *ui) []layout.Widget {
	var add []layout.Widget
	for _, kind := range []string{notify.SinkSyslog, notify.SinkWebhook, notify.SinkEmail} {
		add = append(add, p.f.small(u, "add."+kind, kit.Secondary, "+ "+u.tr.T("notify.kind_"+kind), p.busy,
			func() { p.sink = editSink(newSink(kind)) }))
	}
	parts := []layout.Widget{layout.Spacer{Height: 4}.Layout, ends(u.heading(u.tr.T("notify.destinations")), line(6, add...))}
	c := u.th.C
	for _, s := range p.sinks {
		about := []layout.Widget{
			u.chip(u.tr.T("notify.kind_"+s.Kind), c.Accent),
			u.th.Label(12, c.Text, s.Name).Bold().Layout,
			u.th.Code(11, c.Muted, target(s)).Layout,
		}
		if slices.Contains(p.stats.Tripped, s.ID) {
			about = append(about, u.tipped(member(&p.f.tips, "tripped."+s.ID), u.tr.T("notify.trippedHint"), u.chip(u.tr.T("notify.tripped"), c.Bad)))
		}
		if s.HasSecret {
			about = append(about, u.chip(u.tr.T("notify.credentialSet"), c.Muted))
		}
		if s.Redact {
			about = append(about, u.chip(u.tr.T("notify.redacted"), c.Muted))
		}
		parts = append(parts, p.row(u, s.ID, s.Enabled, about,
			func() { p.sink = editSink(s) },
			func() { p.change(u, func() error { u.app.DeleteNotifySink(s.ID); return nil }, nil) }))
	}
	if len(p.sinks) == 0 {
		parts = append(parts, u.empty(u.tr.T("notify.noDestinations")))
	}
	return parts
}

// target is where a destination is, as its row writes it.
func target(s notify.SinkConfig) string {
	switch s.Kind {
	case notify.SinkSyslog:
		return s.Syslog.Protocol + "://" + s.Syslog.Address
	case notify.SinkWebhook:
		return s.Webhook.URL
	}
	return net.JoinHostPort(s.Email.Host, strconv.Itoa(s.Email.Port))
}

func (p *routingPage) rules(u *ui) []layout.Widget {
	parts := []layout.Widget{layout.Spacer{Height: 4}.Layout, ends(u.heading(u.tr.T("notify.routes")),
		p.f.small(u, "add.route", kit.Secondary, "+ "+u.tr.T("notify.addRoute"), p.busy || len(p.sinks) == 0, func() {
			p.route = editRoute(notify.Route{Enabled: true, Priority: len(p.routes)*10 + 10})
		}))}
	c := u.th.C
	names := map[string]string{}
	for _, s := range p.sinks {
		names[s.ID] = s.Name
	}
	// Rules stay listed even with no destination left: hidden, they could be
	// neither seen nor deleted.
	for _, r := range p.routes {
		var to []string
		for _, id := range r.SinkIDs {
			to = append(to, cmp.Or(names[id], id))
		}
		parts = append(parts, p.row(u, r.ID, r.Enabled, []layout.Widget{
			u.chip(strconv.Itoa(r.Priority), c.Muted),
			u.th.Label(12, c.Text, r.Name).Bold().Layout,
			u.th.Label(12, c.Muted, strings.Join(to, ", ")).Layout,
			orNil(r.Stop, u.chip(u.tr.T("notify.stops"), c.Warn)),
		},
			func() { p.route = editRoute(r) },
			func() { p.change(u, func() error { u.app.DeleteNotifyRoute(r.ID); return nil }, nil) }))
	}
	if len(p.routes) == 0 {
		none := "notify.noRoutes"
		if len(p.sinks) == 0 {
			none = "notify.destinationsFirst"
		}
		parts = append(parts, u.empty(u.tr.T(none)))
	}
	return parts
}

func (p *routingPage) deliveries(u *ui) []layout.Widget {
	parts := []layout.Widget{layout.Spacer{Height: 4}.Layout, ends(u.heading(u.tr.T("notify.deliveryLog")),
		p.f.small(u, "clear", kit.Secondary, u.tr.T("notify.clearLog"), len(p.log) == 0, func() {
			p.log = nil
			go u.app.ClearNotifyLog()
		}))}
	c := u.th.C
	for i := len(p.log) - 1; i >= max(0, len(p.log)-deliveriesShown); i-- {
		e := p.log[i]
		mark, col := "✓", c.Good
		if !e.OK {
			mark, col = "✕", c.Bad
		}
		parts = append(parts, func(gtx C) D {
			gap := layout.Rigid(layout.Spacer{Width: 8}.Layout)
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(u.th.Code(11, c.Muted, u.at(e.Time)).Layout), gap,
				layout.Rigid(u.th.Label(12, col, mark).Layout), gap,
				layout.Rigid(u.th.Label(12, c.Text, e.SinkName).Layout), gap,
				layout.Rigid(u.th.Code(11, c.Muted, e.Target).Layout), gap,
				layout.Flexed(1, u.th.Label(12, c.TextLight, oneLine(cmp.Or(e.Error, e.Subject))).Layout),
			)
		})
	}
	if len(p.log) == 0 {
		parts = append(parts, u.empty(u.tr.T("notify.noDeliveries")))
	}
	return parts
}

// overlay is the destination or the rule being written, over the window.
func (p *routingPage) overlay(gtx C, u *ui) {
	if p.sink != nil && p.sink.layout(gtx, u, p) {
		p.sink = nil
	}
	if p.route != nil && p.route.layout(gtx, u, p) {
		p.route = nil
	}
}

// sinkEditor is a destination being written.
type sinkEditor struct {
	dlg  kit.Dialog
	list widget.List
	f    form
	s    notify.SinkConfig

	// host and port are the address a dialler wants as one string and a form
	// as two.
	host string
	port int
	// mutual has a client certificate asked for: TLS and mutual TLS differ by
	// that alone, so it decides which fields there are. signsIn does the same
	// for an e-mail server's credentials: anonymous is a choice, not a field
	// somebody forgot.
	mutual, signsIn bool
}

func newSink(kind string) notify.SinkConfig {
	return notify.SinkConfig{Kind: kind, Enabled: true,
		Syslog:  notify.SyslogSinkConfig{Protocol: "udp", Facility: 16, PreserveOrigin: true},
		Webhook: notify.WebhookSinkConfig{Method: "POST", PayloadMode: "envelope"},
		Email:   notify.EmailSinkConfig{Port: 587, Encryption: "starttls", Format: "text"},
	}
}

func editSink(s notify.SinkConfig) *sinkEditor {
	e := &sinkEditor{s: s, port: 514}
	e.s.Secret = ""
	e.s.Email.To = slices.Clone(s.Email.To)
	// What an older version left out reads as what it stood for.
	e.s.Webhook.PayloadMode = cmp.Or(s.Webhook.PayloadMode, "envelope")
	e.s.Email.Format = cmp.Or(s.Email.Format, "text")
	if a := s.Syslog.Address; a != "" {
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			host, port = a, ""
		}
		e.host = host
		e.port, _ = strconv.Atoi(port)
	}
	e.mutual = s.Syslog.ClientCertFile != "" || s.Email.TLS.ClientCertFile != ""
	e.signsIn = s.Email.Username != "" || s.HasSecret
	return e
}

// written is the destination the form describes. A half of it that is no
// longer on screen is left out: it would be refused for a field nobody sees.
func (e *sinkEditor) written() notify.SinkConfig {
	s := e.s
	switch s.Kind {
	case notify.SinkSyslog:
		s.Syslog.Address = net.JoinHostPort(strings.Trim(strings.TrimSpace(e.host), "[]"), strconv.Itoa(e.port))
		if s.Syslog.Protocol != "tls" || !e.mutual {
			s.Syslog.ClientCertFile, s.Syslog.ClientKeyFile = "", ""
		}
	case notify.SinkEmail:
		if s.Email.Encryption == "none" || !e.mutual {
			s.Email.TLS.ClientCertFile, s.Email.TLS.ClientKeyFile = "", ""
		}
		if !e.signsIn {
			s.Email.Username, s.Secret = "", ""
		}
	}
	return s
}

// layout draws the dialog and says whether it was closed.
func (e *sinkEditor) layout(gtx C, u *ui, p *routingPage) bool {
	f, s := &e.f, &e.s
	f.begin()
	t := u.tr.T
	parts := []layout.Widget{
		u.labelled(t("notify.name"), f.text(u, "name", &s.Name, "")),
		u.labelled(t("notify.enabled"), f.tick(u, "enabled", &s.Enabled, "")),
	}
	switch s.Kind {
	case notify.SinkSyslog:
		parts = append(parts,
			u.labelled(t("notify.host")+" *", f.text(u, "host", &e.host, "10.0.0.9")),
			u.labelled(t("notify.port")+" *", f.figure(u, "port", &e.port, 1, 65535, wide(110))),
			u.labelled(t("notify.protocol"), pick(f, u, "protocol", &s.Syslog.Protocol, protocols, protocolNames, 110)),
			u.labelled(t("notify.facility"), f.figure(u, "facility", &s.Syslog.Facility, 0, 23, wide(110))),
			u.labelled(t("notify.preserveOrigin"), f.tick(u, "origin", &s.Syslog.PreserveOrigin, "")),
		)
		if s.Syslog.Protocol == "tls" {
			y := &s.Syslog
			parts = append(parts, e.tls(u, &y.CAFile, &y.ClientCertFile, &y.ClientKeyFile, &y.InsecureSkipVerify)...)
		}
	case notify.SinkWebhook:
		parts = append(parts,
			u.labelled("URL *", f.text(u, "url", &s.Webhook.URL, "https://hooks.example.com/...")),
			u.labelled(t("notify.payloadMode"), pick(f, u, "payload", &s.Webhook.PayloadMode, []string{"envelope", "template"},
				[]string{t("notify.payloadEnvelope"), t("notify.payloadTemplate")}, 220)),
			u.labelled(t("notify.token"), f.secret(u, "token", &s.Secret, e.kept(u))),
		)
	case notify.SinkEmail:
		m := &s.Email
		parts = append(parts,
			u.labelled(t("notify.smtpHost")+" *", f.text(u, "host", &m.Host, "smtp.example.com")),
			u.labelled(t("notify.port")+" *", f.figure(u, "port", &m.Port, 1, 65535, wide(110))),
			u.labelled(t("notify.encryption"), pick(f, u, "encryption", &m.Encryption, []string{"starttls", "tls", "none"}, []string{"starttls", "tls", "none"}, 130)),
			u.labelled(t("notify.auth"), pick(f, u, "auth", &e.signsIn, []bool{false, true}, []string{t("notify.authNone"), t("notify.authPassword")}, 260)),
		)
		if e.signsIn {
			parts = append(parts,
				u.labelled(t("notify.username")+" *", f.text(u, "username", &m.Username, "")),
				u.labelled(t("notify.password")+" *", f.secret(u, "password", &s.Secret, e.kept(u))))
		} else {
			parts = append(parts, u.labelled("", u.hint(t("notify.authNoneHint"))))
		}
		parts = append(parts,
			u.labelled(t("notify.from")+" *", f.text(u, "from", &m.From, "")),
			u.labelled(t("notify.to")+" *", f.list(u, "to", &m.To, "ops@example.com, oncall@example.com")))
		if m.Encryption != "none" {
			parts = append(parts, e.tls(u, &m.TLS.CAFile, &m.TLS.ClientCertFile, &m.TLS.ClientKeyFile, &m.TLS.InsecureSkipVerify)...)
		}
		parts = append(parts, u.labelled(t("notify.format"), pick(f, u, "format", &m.Format, []string{"text", "html"}, []string{"text", "html"}, 110)))
	}
	parts = append(parts,
		u.labelled(t("notify.templateSubject"), f.text(u, "subject", &s.Template.Subject, "[{{.Severity}}] {{.Hostname}}", coded())),
		u.labelled(t("notify.templateBody"), f.text(u, "body", &s.Template.Body, "{{.Timestamp}} {{.Hostname}}: {{.Message}}", coded(), rows(3))),
		u.labelled("", u.hint(t("notify.templateHint"))),
		u.labelled(t("notify.maxRate"), f.figure(u, "rate", &s.MaxRate, -1, 1_000_000, wide(110))),
		u.labelled("", u.hint(t("notify.maxRateHint"))),
		u.labelled(t("notify.redact"), f.tick(u, "redact", &s.Redact, "")),
	)

	off := p.busy || !f.reads()
	closed := false
	save := func() {
		out := e.written()
		p.change(u, func() error { return u.app.SaveNotifySink(out) }, func() {
			if p.sink == e {
				p.sink = nil
			}
			u.say(t("notify.sinkSaved"), kit.StateGood)
		})
	}
	actions := ends(
		f.big(u, "test", kit.Secondary, t("notify.sendTest"), off, func() {
			out := e.written()
			p.busy = true
			u.do(func() error { return u.app.TestNotifySink(out) }, func(err error) {
				p.busy = false
				if err != nil {
					u.say(err.Error(), kit.StateBad)
					return
				}
				u.say(t("notify.testSent"), kit.StateGood)
			})
		}),
		line(8,
			f.big(u, "cancel", kit.Secondary, t("notify.cancel"), false, func() { closed = true }),
			f.big(u, "save", kit.Primary, t("notify.save"), off, save)))
	dismissed := u.modal(gtx, &e.dlg, t("notify.kind_"+s.Kind)+" — "+t("notify.destination"), 640, &e.list, parts, actions)
	if f.submitted() && !off {
		save()
	}
	return closed || dismissed
}

// kept says a credential is on file, which is never read back.
func (e *sinkEditor) kept(u *ui) string {
	if e.s.HasSecret {
		return u.tr.T("notify.credentialSet")
	}
	return ""
}

func (e *sinkEditor) tls(u *ui, ca, cert, key *string, skip *bool) []layout.Widget {
	f, t := &e.f, u.tr.T
	hint := "notify.securityTlsHint"
	if e.mutual {
		hint = "notify.securityMtlsHint"
	}
	parts := []layout.Widget{
		u.labelled(t("notify.security"), pick(f, u, "mutual", &e.mutual, []bool{false, true}, []string{t("notify.securityTls"), t("notify.securityMtls")}, 420)),
		u.labelled(t("notify.caFile")+" "+t("notify.optional"), f.path(u, "ca", ca, t("notify.caFilePlaceholder"), u.app.SelectCertFile)),
	}
	if e.mutual {
		parts = append(parts,
			u.labelled(t("notify.clientCert")+" *", f.path(u, "cert", cert, "", u.app.SelectCertFile)),
			u.labelled(t("notify.clientKey")+" *", f.path(u, "key", key, "", u.app.SelectKeyFile)))
	}
	return append(parts,
		u.labelled(t("notify.skipVerify"), f.tick(u, "skip", skip, "")),
		u.labelled("", u.hint(t(hint))))
}

var (
	protocols     = []string{"udp", "tcp", "tls"}
	protocolNames = []string{"UDP", "TCP", "TLS"}
)

// routeEditor is a rule being written.
type routeEditor struct {
	dlg  kit.Dialog
	list widget.List
	f    form
	r    notify.Route
	// least and most are the severities, -1 for any: a pointer in the rule.
	least, most int
	to          map[string]*bool
}

func editRoute(r notify.Route) *routeEditor {
	e := &routeEditor{r: r, least: -1, most: -1, to: map[string]*bool{}}
	if r.Match.MinSeverity != nil {
		e.least = *r.Match.MinSeverity
	}
	if r.Match.MaxSeverity != nil {
		e.most = *r.Match.MaxSeverity
	}
	for _, id := range r.SinkIDs {
		e.to[id] = new(true)
	}
	return e
}

func (e *routeEditor) written(sinks []notify.SinkConfig) notify.Route {
	r := e.r
	r.Match.MinSeverity, r.Match.MaxSeverity, r.SinkIDs = nil, nil, nil
	if e.least >= 0 {
		r.Match.MinSeverity = new(e.least)
	}
	if e.most >= 0 {
		r.Match.MaxSeverity = new(e.most)
	}
	for _, s := range sinks {
		if on := e.to[s.ID]; on != nil && *on {
			r.SinkIDs = append(r.SinkIDs, s.ID)
		}
	}
	return r
}

func (e *routeEditor) layout(gtx C, u *ui, p *routingPage) bool {
	f, r, t := &e.f, &e.r, u.tr.T
	f.begin()
	values, names := []int{-1}, []string{t("notify.any")}
	for s := range models.Severity(8) {
		values = append(values, int(s))
		names = append(names, strconv.Itoa(int(s))+" — "+models.SeverityToLabel(s))
	}
	m := &r.Match
	badPattern := false
	if m.UseRegex && m.Pattern != "" {
		_, err := models.SafeCompileRegex(m.Pattern)
		badPattern = err != nil
	}
	var to []layout.Widget
	for _, s := range p.sinks {
		if e.to[s.ID] == nil {
			e.to[s.ID] = new(bool)
		}
		to = append(to, f.tick(u, "to."+s.ID, e.to[s.ID], s.Name))
	}
	parts := []layout.Widget{
		u.labelled(t("notify.name"), f.text(u, "name", &r.Name, "")),
		u.labelled(t("notify.enabled"), f.tick(u, "enabled", &r.Enabled, "")),
		u.labelled(t("notify.priority"), f.figure(u, "priority", &r.Priority, -1_000_000, 1_000_000, wide(110))),
		u.labelled(t("notify.severityFrom"), pick(f, u, "least", &e.least, values, names, unit.Dp(200))),
		u.labelled(t("notify.severityTo"), pick(f, u, "most", &e.most, values, names, unit.Dp(200))),
		u.labelled(t("notify.hostnames"), f.list(u, "hosts", &m.Hostnames, "web-*, db-master")),
		u.labelled(t("notify.appNames"), f.list(u, "apps", &m.AppNames, "sshd, nginx")),
		u.labelled(t("notify.sources"), f.list(u, "sources", &m.Sources, "10.0.0.0/8, 192.168.1.*")),
		u.labelled(t("notify.pattern"), f.text(u, "pattern", &m.Pattern, "", wrong(badPattern))),
		u.labelled(t("notify.useRegex"), f.tick(u, "regex", &m.UseRegex, "")),
		u.labelled(t("notify.stop"), f.tick(u, "stop", &r.Stop, "")),
		u.labelled(t("notify.sendTo"), line(14, to...)),
		u.hint(t("notify.routeHint")),
	}
	off := p.busy || !f.reads() || badPattern
	closed := false
	save := func() {
		out := e.written(p.sinks)
		p.change(u, func() error { return u.app.SaveNotifyRoute(out) }, func() {
			if p.route == e {
				p.route = nil
			}
			u.say(t("notify.routeSaved"), kit.StateGood)
		})
	}
	dismissed := u.modal(gtx, &e.dlg, t("notify.route"), 640, &e.list, parts, atRight(line(8,
		f.big(u, "cancel", kit.Secondary, t("notify.cancel"), false, func() { closed = true }),
		f.big(u, "save", kit.Primary, t("notify.save"), off, save))))
	if f.submitted() && !off {
		save()
	}
	return closed || dismissed
}
