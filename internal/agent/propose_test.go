package agent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/notify"
)

func plan(b *bench, tool, input string) *Proposal {
	b.t.Helper()
	p, err := b.Plan(tool, input)
	if err != nil {
		b.t.Fatalf("%s %s: %v", tool, input, err)
	}
	return p
}

func TestAnAlertRuleIsProposedAndTried(t *testing.T) {
	b := newBench(t, someMessages()...)
	const in = `{"name":"Links down","summary":"a link is lost","severity":"warning","pattern":"WENT down","host":"core"}`
	got := must[Tried](b, ToolProposeAlert, in)
	if !got.Shown || got.Matched != 2 || got.Looked != 2 || len(got.Examples) != 2 || !strings.HasPrefix(got.Note, "It is shown") {
		t.Errorf("tried: %+v", got)
	}
	want := models.AlertRule{Name: "Links down", Enabled: true, Pattern: "WENT down", MinSeverity: 4, Hostname: "core", Cooldown: 60}
	if p := plan(b, ToolProposeAlert, in); *p.Alert != want || p.Matched != 2 || p.Summary != "a link is lost" {
		t.Errorf("planned: %+v, %+v", p, p.Alert)
	}
	if rules := b.src.GetAlertRules(); slices.ContainsFunc(rules, func(r models.AlertRule) bool { return r.Name == "Links down" }) {
		t.Error("proposing it added it")
	}
	if got := must[Tried](b, ToolProposeAlert, `{"name":"x","pattern":"never","tryOnly":true}`); got.Shown || got.Matched != 0 || got.Looked != 4 || !strings.HasPrefix(got.Note, "None of") {
		t.Errorf("only tried: %+v", got)
	}

	b.src.AddAlertRule(models.AlertRule{Name: "Links Down"})
	for in, why := range map[string]string{
		in:                           "of that name already",
		`{"name":"all"}`:             "at every message",
		`{"name":" ","pattern":"x"}`: "a name",
		`{"name":"x","pattern":"(","regex":true}`:            "does not compile",
		`{"name":"x","severity":"bad"}`:                      "severity is one of",
		`{"name":"x","pattern":"x","cooldownSeconds":90000}`: "between 0 and 3600",
	} {
		if _, refused := b.ask(ToolProposeAlert, in); !strings.Contains(refused, why) {
			t.Errorf("%s: %q, want %q", in, refused, why)
		}
	}
}

// The agent writes stand-ins, and the rule must have the real names: it would
// match nothing otherwise.
func TestAProposalHasTheRealNames(t *testing.T) {
	b := newBench(t, someMessages()...)
	b.allow(Access{Enabled: true, Masked: true})
	seen := must[Messages](b, ToolSearch, `{"limit":1}`).Messages[0]
	in := `{"name":"` + seen.Host + ` alone","host":"` + seen.Host + `","regex":true,"pattern":"\\b` + strings.ReplaceAll(strings.Fields(seen.Text)[1], ".", `\\.`) + `\\b"}`
	got := must[Tried](b, ToolProposeAlert, in)
	if got.Matched != 1 {
		t.Errorf("tried %s: %+v", in, got)
	}
	for _, m := range got.Examples {
		if strings.Contains(m.Text+m.Host+m.Source, "10.20.") || strings.Contains(m.Host, "core") {
			t.Errorf("a real name is said: %+v", m)
		}
	}
	if r := plan(b, ToolProposeAlert, in).Alert; r.Hostname != "core-sw" || r.Pattern != `\b10\.20\.0\.9\b` || r.Name != "core-sw alone" {
		t.Errorf("planned: %+v", r)
	}
	b.src.sinks = []notify.SinkConfig{{ID: "s", Name: "soc", Enabled: true}}
	if _, refused := b.ask(ToolProposeRoute, `{"name":"x","destinations":["soc"],"sources":["192.0.2.0/24"]}`); !strings.Contains(refused, "stand-ins") {
		t.Errorf("a range of stand-ins: %q", refused)
	}
}

func TestARouteGoesToTheDestinationsThereAre(t *testing.T) {
	b := newBench(t, someMessages()...)
	b.src.sinks = []notify.SinkConfig{{ID: "s1", Name: "SOC", Kind: "webhook", Enabled: true}, {ID: "s2", Name: "archive"}, {ID: "s3", Name: "twice"}, {ID: "s4", Name: "Twice"}}
	const in = `{"name":"Errors","destinations":["soc","archive"],"severity":"error","hosts":["core-*"]}`
	got := must[Tried](b, ToolProposeRoute, in)
	if got.Matched != 1 || got.Looked != 2 || !strings.Contains(got.Note, `"archive" is switched off`) {
		t.Errorf("tried: %+v", got)
	}
	p := plan(b, ToolProposeRoute, in)
	if !slices.Equal(p.Route.SinkIDs, []string{"s1", "s2"}) || !slices.Equal(p.To, []string{"SOC", "archive"}) || *p.Route.Match.MaxSeverity != 3 || !p.Route.Enabled {
		t.Errorf("planned: %+v", p)
	}
	for in, why := range map[string]string{
		`{"name":"x","destinations":["http://elsewhere"]}`:          "no destination",
		`{"name":"x","destinations":["twice"]}`:                     "several destinations",
		`{"name":"x","destinations":[]}`:                            "no destination",
		`{"name":"x","destinations":["soc"],"hosts":["["]}`:         "not a valid pattern",
		`{"name":"x","destinations":["soc"],"sources":["core-sw"]}`: "core-sw",
	} {
		if _, refused := b.ask(ToolProposeRoute, in); !strings.Contains(refused, why) {
			t.Errorf("%s: %q, want %q", in, refused, why)
		}
	}
}

func TestAFilterIsProposed(t *testing.T) {
	b := newBench(t, someMessages()...)
	const in = `{"name":"Core","host":"core","severity":"error"}`
	if got := must[Tried](b, ToolProposeFilter, in); got.Matched != 1 || len(got.Examples) != 1 {
		t.Errorf("tried: %+v", got)
	}
	f := plan(b, ToolProposeFilter, in).Filter
	if f.Hostname != "core" || f.SearchMode != "text" || !slices.Equal(f.Severities, []int{0, 1, 2, 3}) {
		t.Errorf("planned: %+v", f)
	}
	if _, refused := b.ask(ToolProposeFilter, `{"name":"x"}`); !strings.Contains(refused, "every message") {
		t.Errorf("an empty one: %q", refused)
	}
}

func TestASourceRuleIsTriedOnTheRawMessages(t *testing.T) {
	odd := func(ago time.Duration, raw string) models.SyslogMessage {
		m := message(ago, 6, "level=error", "", "10.20.0.7", raw)
		m.RawMessage = "<134>" + raw
		return m
	}
	b := newBench(t, append(someMessages(), odd(time.Minute, "level=error msg=\"disk full\" host=nas"), odd(2*time.Minute, "level=info msg=\"ok\" host=nas"))...)
	const in = `{"name":"NAS","sources":["10.20.0.7"],"format":"logfmt"}`
	got := must[Tried](b, ToolProposeSource, in)
	if got.Matched != 2 || got.Looked != 2 || len(got.Examples) != 2 {
		t.Fatalf("tried: %+v", got)
	}
	if e := got.Examples[0]; e.Severity != "Error" || !strings.Contains(e.Text, "disk full") || !strings.Contains(e.Raw, "level=error") {
		t.Errorf("read with it: %+v", e)
	}
	if r := plan(b, ToolProposeSource, in).Source; r.Format.Mode != models.ImportLogfmt || !r.Enabled || !slices.Equal(r.Match.Sources, []string{"10.20.0.7"}) {
		t.Errorf("planned: %+v", r)
	}
	for in, why := range map[string]string{
		`{"name":"x","format":"json"}`:                                          "say which messages",
		`{"name":"x","sources":["10.20.0.7"],"format":"xml"}`:                   "xml",
		`{"name":"x","sources":["10.20.0.7"],"contains":"nothing like it"}`:     "none of the 2",
		`{"name":"x","sources":["10.20.0.7"],"pattern":"a"}`:                    "format custom",
		`{"name":"x","sources":["10.20.0.7"],"noHostname":true,"hostname":"a"}`: "give one of",
		`{"name":"x","sources":["10.20.0.7"],"timezone":"Mars/Phobos"}`:         "Mars",
	} {
		if _, refused := b.ask(ToolProposeSource, in); !strings.Contains(refused, why) {
			t.Errorf("%s: %q, want %q", in, refused, why)
		}
	}
	// Added after a rule that reads the same messages, it would do nothing.
	if _, err := b.src.SaveSourceRule(models.SourceRule{Name: "all of it", Enabled: true, Match: models.SourceMatch{Sources: []string{"10.20.0.0/16"}}}); err != nil {
		t.Fatal(err)
	}
	if _, refused := b.ask(ToolProposeSource, in); !strings.Contains(refused, `"all of it" reads these messages already`) {
		t.Errorf("behind another rule: %q", refused)
	}
}

func TestNothingIsPlannedOfAnotherTool(t *testing.T) {
	b := newBench(t)
	if _, err := b.Plan(ToolSearch, `{}`); err == nil {
		t.Error("a search was planned")
	}
}
