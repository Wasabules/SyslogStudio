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

// A raw message carries its sender's name, which nothing in its shape gives
// away: it is replaced as its column is, and not inside a longer name.
func TestAMessagesOwnHostIsReplacedInItsText(t *testing.T) {
	for _, c := range []struct{ host, text, want string }{
		{"web-01", "<34>1 - web-01 sshd - - - up", "<34>1 - host-01 sshd - - - up"},
		{"web-01", "WEB-01: web-01, (web-01).", "host-01: host-01, (host-01)."},
		{"web-01", "web-011 my-web-01 web-01-b é", "web-011 my-web-01 web-01-b é"},
		{"web", "web.corp.local talks to web", "example-01.invalid talks to host-01"},
		{"web.corp.local", "from web.corp.local.", "from host-01."},
		{"10.0.0.1", "from 10.0.0.1", "from 192.0.2.1"},
		{"localhost", "from localhost", "from localhost"},
		{"", "nothing here", "nothing here"},
		{"-", "a - b", "a - b"},
		{"éa", "éa İ ÉA éa", "host-01 İ ÉA host-01"},
	} {
		if got := New().TextFrom(c.host, c.text); got != c.want {
			t.Errorf("%s in %q: %q, want %q", c.host, c.text, got, c.want)
		}
	}
}
