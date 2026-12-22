package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"SyslogStudio/internal/agent"
)

// connected is an agent's program speaking to the server over pipes, as it
// does over the standard input and output.
func connected(t *testing.T, ask asker) *mcp.ClientSession { return connectedTo(t, false, ask) }

func connectedTo(t *testing.T, proposes bool, ask asker) *mcp.ClientSession {
	t.Helper()
	toServer, fromClient := io.Pipe()
	toClient, fromServer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = newServer("1.2.3", proposes, ask).Run(ctx, &mcp.IOTransport{Reader: toServer, Writer: fromServer})
	}()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "7"}, nil).
		Connect(ctx, &mcp.IOTransport{Reader: toClient, Writer: fromClient}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Close()
		cancel()
		<-ended
	})
	return session
}

func said(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String()
}

func TestAnAgentsQuestionIsPassedOn(t *testing.T) {
	var asked agent.Request
	s := connected(t, func(_ context.Context, req agent.Request) (agent.Answer, error) {
		asked = req
		return agent.Answer{Output: json.RawMessage(`{"total":1,"page":1,"more":false,"messages":[{"severity":"Error","text":"down","time":"2026-01-02T03:04:05Z","received":"2026-01-02T03:04:05Z","facility":"local0"}]}`)}, nil
	})
	got, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: agent.ToolSearch, Arguments: map[string]any{"query": "down", "severity": "error", "limit": 1}})
	if err != nil || got.IsError {
		t.Fatalf("%v, %s", err, said(got))
	}
	if asked.Client != "test-agent 7" || asked.Tool != agent.ToolSearch || !strings.Contains(string(asked.Input), `"query":"down"`) {
		t.Errorf("asked: %+v %s", asked, asked.Input)
	}
	if !strings.Contains(said(got), `"text":"down"`) || got.StructuredContent == nil {
		t.Errorf("answered: %s, %v", said(got), got.StructuredContent)
	}
}

func TestARefusalReachesTheAgent(t *testing.T) {
	s := connected(t, func(context.Context, agent.Request) (agent.Answer, error) {
		return agent.Answer{Error: agent.ErrOff.Error()}, nil
	})
	got, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: agent.ToolStatus})
	if err != nil || !got.IsError || !strings.Contains(said(got), "Settings > AI agent") {
		t.Errorf("%v, %+v", err, got)
	}
}

// Everything offered reads, says so, and is described field by field.
func TestTheToolsOffered(t *testing.T) {
	s := connected(t, nil)
	list, err := s.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Description == "" {
			t.Errorf("%s: %+v", tool.Name, tool)
		}
	}
	slices.Sort(names)
	want := []string{agent.ToolAlerts, agent.ToolDevices, agent.ToolGroups, agent.ToolSearch, agent.ToolTimeline, agent.ToolRouting, agent.ToolStatus}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("offered: %v, want %v", names, want)
	}
	for _, tool := range list.Tools {
		if tool.Name != agent.ToolSearch {
			continue
		}
		schema, _ := json.Marshal(tool.InputSchema)
		// The filter's fields are the tool's own, not in an object of theirs.
		for _, field := range []string{`"query":{`, `"severity":{`, `"from":{`, `"limit":{`} {
			if !strings.Contains(string(schema), field) {
				t.Errorf("%s is not among: %s", field, schema)
			}
		}
	}
}

// The tools that propose are the assistant's: an agent connected from outside
// has no window to show a proposal in.
func TestTheAssistantCanPropose(t *testing.T) {
	s := connectedTo(t, true, nil)
	list, err := s.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tool := range list.Tools {
		if agent.Proposes(tool.Name) {
			n++
		}
	}
	if n != 4 || len(list.Tools) != 11 {
		t.Errorf("%d tools, %d that propose", len(list.Tools), n)
	}
}

func TestThePromptsAreAsked(t *testing.T) {
	s := connected(t, nil)
	list, err := s.ListPrompts(context.Background(), nil)
	if err != nil || len(list.Prompts) != len(prompts) {
		t.Fatalf("%v, %+v", err, list)
	}
	for _, p := range prompts {
		got, err := s.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: p.name, Arguments: map[string]string{p.argument: "word\nline"}})
		if err != nil || len(got.Messages) != 1 || !strings.Contains(got.Messages[0].Content.(*mcp.TextContent).Text, "word line") {
			t.Errorf("%s: %v, %+v", p.name, err, got)
		}
	}
}

// With no SyslogStudio and no service, the person is told what to do.
func TestNothingRuns(t *testing.T) {
	dir := t.TempDir()
	if err := agent.Change(dir, func(a *agent.Access) { a.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	ask := runningOn(dir, "1.2.3")
	got, err := ask(context.Background(), agent.Request{Tool: agent.ToolStatus})
	if err != nil || got.Output == nil && !strings.Contains(got.Error, "SyslogStudio") {
		t.Errorf("%+v, %v", got, err)
	}
}
