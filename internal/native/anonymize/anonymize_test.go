package anonymize

import (
	"encoding/json"
	"os"
	"testing"
)

// The cases are lib/redact.ts's too (frontend/tests/redact.test.ts): put to one
// mapping in order, since a stand-in's number is the order it was given in.
func TestTheStandInsAreTheWebviews(t *testing.T) {
	data, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Kind, In, Out string }
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 30 {
		t.Fatalf("only %d cases", len(cases))
	}
	m := New()
	of := map[string]func(string) string{"ip": m.IP, "mac": m.MAC, "host": m.Host, "text": m.Text}
	for _, c := range cases {
		if got := of[c.Kind](c.In); got != c.Out {
			t.Errorf("%s %q\n got %q\nwant %q", c.Kind, c.In, got, c.Out)
		}
	}
}

func BenchmarkText(b *testing.B) {
	m := New()
	for b.Loop() {
		m.Text("Failed password for invalid user admin from 10.4.2.17 port 51234 ssh2 on web-01.example.com")
	}
}

// The cases are lib/redact.ts's too (frontend/tests/own-host.test.ts), each put
// to a mapping of its own.
func TestAMessagesOwnHostIsReplacedInItsText(t *testing.T) {
	data, err := os.ReadFile("../../../frontend/tests/own-host.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Host, Text, Want string }
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatal(len(cases), "cases:", err)
	}
	for _, c := range cases {
		if got := New().TextFrom(c.Host, c.Text); got != c.Want {
			t.Errorf("%s in %q: %q, want %q", c.Host, c.Text, got, c.Want)
		}
	}
}
