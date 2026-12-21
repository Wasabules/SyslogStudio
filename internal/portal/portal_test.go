package portal

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

// The FileChooser is asked with its filters as the portal's a(sa(us)) reads
// them, globs, the first chosen; a folder is asked without them, and a save
// with the name it proposes.
func TestTheFileChooserIsAskedAsThePortalReadsIt(t *testing.T) {
	opts := chooserOptions(FileChoice{Title: "Export", Name: "logs.csv", Save: true, Multiple: true,
		Filters: []FileFilter{{Name: "CSV", Patterns: []string{"*.csv", " "}}, {Name: "Empty"}}})
	if opts["current_name"].Value() != "logs.csv" || opts["multiple"].Value() != nil {
		t.Errorf("a save: %v", opts)
	}
	if got := dbus.SignatureOf(opts["filters"].Value()).String(); got != "a(sa(us))" {
		t.Errorf("filters signed %s", got)
	}
	filters := opts["filters"].Value().([]filterSpec)
	if len(filters) != 1 || filters[0].Name != "CSV" || len(filters[0].Patterns) != 1 || filters[0].Patterns[0] != (filterPattern{0, "*.csv"}) {
		t.Errorf("filters %+v", filters)
	}
	if got := dbus.SignatureOf(opts["current_filter"].Value()).String(); got != "(sa(us))" {
		t.Errorf("the filter chosen signed %s", got)
	}

	folder := chooserOptions(FileChoice{Directory: true, Multiple: true, Filters: []FileFilter{{Name: "CSV", Patterns: []string{"*.csv"}}}})
	if folder["directory"].Value() != true || folder["multiple"].Value() != true || folder["filters"].Value() != nil {
		t.Errorf("a folder: %v", folder)
	}
}

// What the portal answers is URIs; a path is what the application opens.
func TestTheChosenURIsArePaths(t *testing.T) {
	got := pathsOf([]string{"file:///home/me/My%20logs/web.txt", "https://example.com/x", "file:///run/user/1000/doc/ab12/x.csv", "%zz"})
	want := []string{"/home/me/My logs/web.txt", "/run/user/1000/doc/ab12/x.csv"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("paths %q", got)
	}
}
