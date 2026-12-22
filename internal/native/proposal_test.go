package native

import (
	"image"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/agent"
	"SyslogStudio/internal/assistant"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/i18n"
	"SyslogStudio/internal/notify"
)

// proposing opens the panel on a proposal, whose card has come.
func proposing(t *testing.T, app *fakeApp, tool, locale string, plan agent.Proposal) (*window, *fakeAgents, *proposal) {
	t.Helper()
	a := allowed()
	a.plan = &plan
	w := open(t, app, locale, nil)
	w.size, w.u.agents = image.Pt(1500, 900), a
	p := &w.u.assist
	w.until("the agent found", func() bool { return p.found })
	w.u.toggleAssistant()
	w.u.askAssistant("make me one")
	w.until("the session", func() bool { return p.session != nil })
	a.says(assistant.Event{Kind: assistant.Call, ID: "1", Tool: tool, Input: `{"name":"x"}`})
	a.says(assistant.Event{Kind: assistant.CallDone, ID: "1"})
	a.says(assistant.Event{Kind: assistant.Done})
	w.until("the card", func() bool { return len(p.entries) == 2 && p.entries[1].offer != nil })
	offer := p.entries[1].offer
	// Not under the pointer of a click meant for something else.
	offer.armed = time.Now().Add(time.Hour)
	offer.apply.Click()
	w.frame()
	if offer.state != proposalOffered {
		t.Fatal("a click as the card came was taken")
	}
	offer.armed = time.Time{}
	w.frame()
	return w, a, offer
}

func anAlert() agent.Proposal {
	return agent.Proposal{
		About: agent.About{Name: "Links down", Summary: "Says when a port of core-sw goes down."}, Tried: true, Looked: 1000, Matched: 12,
		Alert: &models.AlertRule{Name: "Links down", Enabled: true, Pattern: `port \d+ went down`, UseRegex: true, MinSeverity: 4, Hostname: "core-sw", Cooldown: 60},
	}
}

func TestAProposedAlertRuleIsAdded(t *testing.T) {
	app := newFakeApp()
	before := len(app.GetAlertRules())
	w, a, offer := proposing(t, app, agent.ToolProposeAlert, "en", anAlert())
	w.shot("proposal-alert")
	for _, s := range []string{"New alert rule: Links down", "Warning and above", `port \d+ went down (regular expression)`, "core-sw", "It matches 12."} {
		if !w.shows(s) {
			t.Errorf("not shown: %q", s)
		}
	}
	if len(app.GetAlertRules()) != before {
		t.Fatal("added before the person said so")
	}
	w.click("Add")
	w.until("the rule is added", func() bool { return offer.state == proposalApplied && len(app.GetAlertRules()) == before+1 })
	w.until("it is said", func() bool { return w.shows("Added.") })
	// Pressed again, nothing more.
	offer.apply.Click()
	w.frame()
	w.u.askAssistant("thanks")
	w.until("the next question", func() bool { return len(a.questions()) == 2 })
	if q := a.questions()[1]; q != "[SyslogStudio: the person added the alert rule \"Links down\".]\nthanks" {
		t.Errorf("the agent is told %q", q)
	}
	if n := len(app.GetAlertRules()); n != before+1 {
		t.Errorf("%d rules", n)
	}
}

func TestAProposalIsDeclinedOrOpenedInItsForm(t *testing.T) {
	app := newFakeApp()
	before := len(app.GetAlertRules())
	w, _, offer := proposing(t, app, agent.ToolProposeAlert, "en", anAlert())
	w.click("No thanks")
	w.frame()
	if offer.state != proposalDeclined || w.shows("Open in the form") || len(app.GetAlertRules()) != before {
		t.Errorf("declined: %+v", offer)
	}

	w, _, _ = proposing(t, app, agent.ToolProposeAlert, "en", anAlert())
	w.click("Open in the form")
	w.frame()
	f := &w.u.alerts.form
	if w.u.page != pageAlerts || !f.open || f.name.Text() != "Links down" || f.host.Text() != "core-sw" || !f.regexMode || f.rule.ID != "" {
		t.Errorf("the form: %+v", f.rule)
	}
}

func TestAProposedRouteSaysWhereMessagesGo(t *testing.T) {
	app := newFakeApp()
	r := notify.Route{Name: "Everything", Enabled: true, SinkIDs: []string{"s1"}, Priority: 10}
	w, _, offer := proposing(t, app, agent.ToolProposeRoute, "en", agent.Proposal{About: agent.About{Name: "Everything"}, Route: &r, To: []string{"SOC webhook"}})
	w.shot("proposal-route")
	if !w.shows("SOC webhook") || !w.shows("Every message") {
		t.Errorf("not said: %q", w.texts())
	}
	w.click("Add")
	w.until("the route is added", func() bool { return offer.state == proposalApplied })
	if got := app.GetNotifyRoutes(); got[len(got)-1].Name != "Everything" {
		t.Errorf("routes: %+v", got)
	}
}

func TestAProposedSourceRuleIsAdded(t *testing.T) {
	app := newFakeApp()
	r := models.SourceRule{Name: "NAS", Enabled: true, Match: models.SourceMatch{Sources: []string{"10.4.2.1"}}, HostnameFromSource: true,
		Format: models.ImportFormat{Mode: models.ImportCustom, Pattern: `^(?P<level>\w+) (?P<msg>.*)$`}}
	plan := agent.Proposal{About: agent.About{Name: "NAS"}, Source: &r, Tried: true, Looked: 40, Matched: 40}
	w, _, offer := proposing(t, app, agent.ToolProposeSource, "en", plan)
	w.shot("proposal-source")
	if !w.shows("10.4.2.1") || !w.shows("hostname = address") || !w.shows(r.Format.Pattern) {
		t.Errorf("not said: %q", w.texts())
	}
	w.click("Add")
	w.until("the rule is added", func() bool { return offer.state == proposalApplied && len(app.GetSourceRules()) == 1 })

	w, _, _ = proposing(t, app, agent.ToolProposeSource, "en", plan)
	w.click("Open in the form")
	w.until("its form", func() bool { return w.u.rule != nil && w.u.rule.r.Name == "NAS" })
}

func TestAProposedFilterIsShownAndKept(t *testing.T) {
	app := newFakeApp()
	c := models.FilterCriteria{Hostname: "web-01", Severities: []int{0, 1, 2, 3}, SearchMode: "text"}
	w, _, offer := proposing(t, app, agent.ToolProposeFilter, "en", agent.Proposal{About: agent.About{Name: "Web"}, Filter: &c, Tried: true, Matched: 7})
	w.u.logs.bar.saved = []savedFilter{{ID: "mine", Name: "web", Criteria: models.FilterCriteria{Hostname: "mine"}}}
	w.shot("proposal-filter")
	w.click("Show in the log")
	w.frame()
	if w.u.logs.filter.Hostname != "web-01" || offer.state != proposalOffered {
		t.Errorf("in force: %+v, state %v", w.u.logs.filter, offer.state)
	}
	offer.apply.Click()
	w.until("the filter is kept", func() bool { return strings.Contains(app.pref("saved-filters"), "Web (2)") })
	if got := w.u.logs.bar.saved; len(got) != 2 || got[1].Criteria.Hostname != "mine" {
		t.Errorf("one of the person's own was written over: %+v", got)
	}
}

// What is not on the card would be added unseen.
func TestTheCardSaysEveryFieldOfASourceRule(t *testing.T) {
	r := models.SourceRule{Name: "x", Enabled: true, AppName: "raid", LevelFrom: models.LevelFromMessage, ArrivalTime: true, Encoding: models.EncodingLatin1, Hostname: "nas-7",
		Match:  models.SourceMatch{Hostnames: []string{"nas-*"}, AppNames: []string{"md*"}, Pattern: "unit="},
		Format: models.ImportFormat{Mode: models.ImportJSON, JSONTime: "when", JSONLevel: "lvl", JSONMessage: "said", JSONHost: "box", JSONApp: "prog", TimeLayout: "02/01/2006", Timezone: "Europe/Paris"}}
	w, _, _ := proposing(t, newFakeApp(), agent.ToolProposeSource, "en", agent.Proposal{About: agent.About{Name: "x"}, Source: &r})
	said := strings.Join(strings.Fields(strings.Join(w.texts(), " ")), " ")
	for _, s := range []string{"raid", "From the message text", "arrival time", "iso-8859-1", "nas-7", "nas-*", "md*", "unit=", "when", "lvl", "said", "box", "prog", "02/01/2006", "Europe/Paris"} {
		if !strings.Contains(said, s) {
			t.Errorf("not on the card: %q", s)
		}
	}
}

// Hidden in anonymous mode, as everything drawn is.
func TestAProposalIsHiddenInAnonymousMode(t *testing.T) {
	r := models.AlertRule{Name: "x", MinSeverity: -1, Pattern: "from 10.20.0.1"}
	w, _, _ := proposing(t, newFakeApp(), agent.ToolProposeAlert, "en", agent.Proposal{About: agent.About{Name: "x"}, Alert: &r})
	if !w.shows("10.20.0.1") {
		t.Fatal("the address is not drawn: the next check would show nothing")
	}
	w.u.setAnonymous(w.gtx(), true)
	w.frame()
	if w.shows("10.20.0.1") {
		t.Error("an address is drawn in anonymous mode")
	}
}

func TestAProposalInEveryLanguage(t *testing.T) {
	for _, l := range i18n.Supported {
		w, _, _ := proposing(t, newFakeApp(), agent.ToolProposeAlert, l, anAlert())
		for _, s := range w.texts() {
			if strings.Contains(s, "native.") {
				t.Errorf("%s: %q is a key, not a text", l, s)
			}
		}
		w.shot("proposal-" + l)
	}
}
