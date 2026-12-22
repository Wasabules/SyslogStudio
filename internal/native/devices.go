package native

import (
	"cmp"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/text"
	"gioui.org/unit"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// devicesEvery is how often what was heard is read again while it is shown.
const devicesEvery = 2 * time.Second

// devicesPane is every address messages arrive from, heard since the engine
// started or kept in the history, with how it is read (SourceDevices.svelte).
// One whose messages bend the RFCs or have no hostname, and that no rule
// reads, is marked: it could use one.
type devicesPane struct {
	f       form
	devices []models.SourceDevice
	stored  map[string]int
	next    time.Time
	asking  bool

	filter string
	needy  bool
	sort   string
}

func (p *devicesPane) enter(u *ui) {
	p.next = time.Time{}
	p.sort = cmp.Or(p.sort, "last")
	ask(u, func() []models.GroupSummary { return u.app.QueryMessageGroups(models.FilterCriteria{}, "sourceIP") }, func(groups []models.GroupSummary) {
		p.stored = map[string]int{}
		for _, g := range groups {
			if g.Key != "" {
				p.stored[g.Key] = g.Count
			}
		}
	})
}

func (p *devicesPane) refresh(gtx C, u *ui) {
	if !gtx.Now.Before(p.next) && !p.asking {
		p.asking, p.next = true, gtx.Now.Add(devicesEvery)
		ask(u, u.app.GetSourceDevices, func(d []models.SourceDevice) { p.asking, p.devices = false, d })
	}
	gtx.Execute(op.InvalidateCmd{At: p.next})
}

// couldUseRule says whether a device bends the RFCs or sends no hostname, with
// no rule to read it.
func couldUseRule(d *models.SourceDevice) bool {
	return d != nil && d.ReadBy == "" && (d.NonStandard > 0 || d.NoHostname > 0)
}

type deviceRow struct {
	address string
	heard   *models.SourceDevice // nil for one only the history knows
	stored  int
}

func (p *devicesPane) rows() []deviceRow {
	var rows []deviceRow
	seen := map[string]bool{}
	for i := range p.devices {
		d := &p.devices[i]
		seen[d.Address] = true
		rows = append(rows, deviceRow{d.Address, d, p.stored[d.Address]})
	}
	for a, n := range p.stored {
		if !seen[a] {
			rows = append(rows, deviceRow{address: a, stored: n})
		}
	}
	needle := strings.ToLower(strings.TrimSpace(p.filter))
	rows = slices.DeleteFunc(rows, func(r deviceRow) bool {
		if p.needy && !couldUseRule(r.heard) {
			return true
		}
		said := []string{r.address}
		if d := r.heard; d != nil {
			said = append(append(said, d.Hostnames...), d.MAC, d.Vendor)
		}
		return !slices.ContainsFunc(said, func(s string) bool { return strings.Contains(strings.ToLower(s), needle) })
	})
	by := func(r deviceRow) int64 {
		d := r.heard
		switch {
		case p.sort == "stored":
			return int64(r.stored)
		case d == nil || p.sort == "address":
			return 0
		case p.sort == "messages":
			return d.Messages
		case p.sort == "rate":
			return d.PerMinute
		}
		return d.LastSeen.UnixNano()
	}
	slices.SortFunc(rows, func(a, b deviceRow) int {
		return cmp.Or(cmp.Compare(by(b), by(a)), compareAddresses(a.address, b.address))
	})
	return rows
}

func compareAddresses(a, b string) int {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX == nil && errY == nil {
		return x.Compare(y)
	}
	return strings.Compare(a, b)
}

// The table's columns.
const (
	deviceHeard = unit.Dp(130)
	deviceCount = unit.Dp(76)
	deviceAct   = unit.Dp(110)
)

func (p *devicesPane) parts(gtx C, u *ui) []layout.Widget {
	p.refresh(gtx, u)
	f, t, c := &p.f, u.tr.T, u.th.C
	f.begin()
	rows := p.rows()
	needing := 0
	for _, r := range rows {
		if couldUseRule(r.heard) {
			needing++
		}
	}
	parts := []layout.Widget{
		u.para(t("sources.devicesIntro")),
		u.hint(t("sources.macLocalOnly")),
		line(10,
			fixed(230, f.text(u, "filter", &p.filter, t("sources.devicesFilter"))),
			f.tick(u, "needy", &p.needy, t("sources.devicesAttention")),
			pick(f, u, "sort", &p.sort, []string{"last", "messages", "rate", "stored", "address"},
				[]string{t("sources.sortLast"), t("sources.sortMessages"), t("sources.sortRate"), t("sources.sortStored"), t("sources.sortAddress")}, 170),
			f.small(u, "again", kit.Secondary, t("sources.devicesClear"), false, func() {
				ask(u, func() bool { u.app.ClearSourceDevices(); return true }, func(bool) { p.devices, p.next = nil, time.Time{} })
			})),
		u.hint(t("sources.devicesSummary", "devices", len(rows), "attention", needing)),
	}
	if len(rows) == 0 {
		return append(parts, u.empty(t("sources.devicesEmpty")))
	}
	head := func(key string, right bool) layout.Widget {
		l := u.th.Label(11, c.Muted, t(key)).Bold()
		if right {
			l = l.Aligned(text.End)
		}
		return l.Layout
	}
	parts = append(parts, deviceLine(head("sources.colDevice", false), head("sources.colHeard", false), head("sources.colMessages", true),
		head("sources.colRate", true), head("sources.colStored", true), layout.Spacer{}.Layout))
	for _, r := range rows {
		parts = append(parts, p.row(gtx, u, r))
	}
	return parts
}

func deviceLine(device, heard, messages, rate, stored, act layout.Widget) layout.Widget {
	return func(gtx C) D {
		gap := layout.Rigid(layout.Spacer{Width: 8}.Layout)
		return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
			layout.Flexed(1, func(gtx C) D {
				width := gtx.Constraints.Max.X
				gtx.Constraints.Min.X = 0
				d := device(gtx)
				d.Size.X = width
				return d
			}), gap,
			layout.Rigid(fixed(deviceHeard, heard)), gap,
			layout.Rigid(fixed(deviceCount, messages)), gap,
			layout.Rigid(fixed(deviceCount, rate)), gap,
			layout.Rigid(fixed(deviceCount, stored)), gap,
			layout.Rigid(fixed(deviceAct, act)))
	}
}

func (p *devicesPane) row(gtx C, u *ui, r deviceRow) layout.Widget {
	c, t, d := u.th.C, u.tr.T, r.heard
	ip, mac, host := func(s string) string { return s }, func(s string) string { return s }, func(s string) string { return s }
	if u.anonymous {
		ip, mac, host = u.masks.IP, u.masks.MAC, u.masks.Host
	}
	count := func(n int64) layout.Widget {
		return u.th.Code(12, c.Text, u.number(int(n))).Aligned(text.End).Layout
	}
	none := layout.Spacer{}.Layout
	address := []layout.Widget{u.th.Code(12, c.Text, ip(r.address)).Layout}
	heard, messages, rate, stored := u.th.Label(12, c.Muted, t("sources.devNotHeard")).Layout, none, none, none
	if r.stored > 0 {
		stored = count(int64(r.stored))
	}
	var more []layout.Widget
	rules := u.settings.sources.rules
	known := ""
	if d != nil {
		known = d.MAC
		address = append(address, u.th.Label(11, c.Muted, d.Protocol).Layout, u.th.Label(12, c.TextLight, cmp.Or(host(d.Hostname), "—")).Layout)
		at := d.LastSeen.In(u.zone)
		shown := u.at(d.LastSeen)
		if at.Format(time.DateOnly) == gtx.Now.In(u.zone).Format(time.DateOnly) {
			shown = at.Format(time.TimeOnly) // The time alone for today.
		}
		heard = u.th.Code(11, c.TextLight, shown).Layout
		messages, rate = count(d.Messages), count(d.PerMinute)
		more = p.badges(u, d, rules, ip, mac, host)
	}
	_, has := ruleFor(rules, r.address, known)
	label := "sources.devRead"
	if has {
		label = "sources.devEditRule"
	}
	act := p.f.small(u, "rule."+r.address, kit.Secondary, t(label), false, func() { p.write(u, r) })
	card := u.card(column(6, deviceLine(line(8, address...), heard, messages, rate, stored, act), orNil(len(more) > 0, line(6, more...))))
	if !couldUseRule(d) {
		return card
	}
	return marked(card, c.Warn)
}

// badges say how a device is read, and what is known of the machine itself.
func (p *devicesPane) badges(u *ui, d *models.SourceDevice, rules []models.SourceRule, ip, mac, host func(string) string) []layout.Widget {
	c, t := u.th.C, u.tr.T
	var out []layout.Widget
	add := func(s, tip string, warn bool) {
		col := c.Muted
		if warn {
			col = c.Warn
		}
		w := u.chip(s, col)
		if tip != "" {
			w = u.tipped(member(&p.f.tips, d.Address+s), tip, w)
		}
		out = append(out, w)
	}
	switch {
	case d.ThisMachine:
		add(t("sources.macThisMachine"), "", false)
	case !d.OnLink:
		add(t("sources.macRouted"), t("sources.macRoutedHint"), false)
	case d.MAC != "":
		s := mac(d.MAC)
		if d.Vendor != "" {
			s += " · " + d.Vendor
		}
		add(s, "", false)
		if d.Randomized {
			add(t("sources.macPrivate"), t("sources.macPrivateHint"), false)
		}
	default:
		add(t("sources.macUnknown"), "", false)
	}
	if n := len(d.Hostnames); n > 1 {
		var names []string
		for _, h := range d.Hostnames {
			names = append(names, host(h))
		}
		add(t("sources.badgeHosts", "count", n), t("sources.badgeHostsHint")+" "+strings.Join(names, ", "), false)
	}
	if d.ReadBy != "" {
		add(t("sources.badgeRule", "name", u.masked(d.ReadBy)), "", false)
	}
	if d.NonStandard > 0 {
		add(t("sources.badgeBends", "pct", max(1, int(math.Round(100*float64(d.NonStandard)/float64(max(1, d.Messages)))))), "", true)
	}
	if d.NoPriority > 0 {
		add(t("sources.badgeNoPri"), "", true)
	}
	if d.NoHostname > 0 {
		add(t("sources.badgeNoHost"), "", true)
	}
	if d.ReadBy == "" && d.NonStandard == 0 && d.NoHostname == 0 {
		add(t("sources.badgeStandard"), "", false)
	}
	masked := func(list []string, mask func(string) string) string {
		var out []string
		for _, s := range list {
			out = append(out, mask(s))
		}
		return strings.Join(out, ", ")
	}
	if len(d.PreviousMACs) > 0 {
		add(t("sources.badgeMacChanged"), t("sources.badgeMacChangedHint", "macs", masked(d.PreviousMACs, mac)), true)
	}
	if len(d.AlsoAt) > 0 {
		add(t("sources.badgeAlsoAt", "addresses", masked(d.AlsoAt, ip)), t("sources.badgeAlsoAtHint"), false)
	}
	if name, at := oldRule(rules, d); name != "" {
		add(t("sources.badgeRuleOld", "name", u.masked(name), "address", ip(at)), t("sources.badgeRuleOldHint"), true)
	}
	return out
}

// oldRule is the rule that names an address a device had, when none names the
// one it has.
func oldRule(rules []models.SourceRule, d *models.SourceDevice) (name, address string) {
	if _, ok := ruleFor(rules, d.Address, d.MAC); ok {
		return "", ""
	}
	for _, a := range d.AlsoAt {
		for _, r := range rules {
			if slices.ContainsFunc(r.Match.Sources, func(s string) bool { return strings.TrimSpace(s) == a }) {
				return r.Name, a
			}
		}
	}
	return "", ""
}

// vendorTemplates are the makers whose devices a template fits: a suggestion,
// never applied by itself.
var vendorTemplates = []struct {
	maker *regexp.Regexp
	id    string
}{
	{regexp.MustCompile(`(?i)hikvision|dahua|axis communications|hanwha|uniview|reolink|amcrest|vivotek|mobotix|milesight`), "camera"},
	{regexp.MustCompile(`(?i)cisco|mikrotik|routerboard`), "no-hostname"},
}

func (p *devicesPane) write(u *ui, r deviceRow) {
	mac, hostname, vendor, advice := "", "", "", ""
	if r.heard != nil {
		mac, hostname, vendor = r.heard.MAC, r.heard.Hostname, r.heard.Vendor
	}
	rule, has := ruleFor(u.settings.sources.rules, r.address, mac)
	if !has {
		rule = ruleForAddress(r.address, hostname)
		for _, v := range vendorTemplates {
			if advice == "" && v.maker.MatchString(vendor) {
				advice = v.id
			}
		}
	}
	samples := samplesForRule(u.logs.live.msgs, rule)
	if d := r.heard; d != nil && d.LastRaw != "" && !slices.ContainsFunc(samples, func(s models.SourceSample) bool { return s.SourceIP == r.address }) {
		samples = []models.SourceSample{{Raw: d.LastRaw, SourceIP: r.address, Protocol: d.Protocol}}
	}
	u.rule = editRule(rule, samples, vendor, advice)
}
