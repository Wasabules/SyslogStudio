// Package layering holds which packages may depend on which window toolkit.
package layering

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// webviewOnly lists the packages that may depend on Wails, directly or not.
//
// Everything else must build and run without it. The engine, --headless and
// the system service run with no window, and a package that reaches for the
// Wails runtime there hands it a context the runtime did not issue — which it
// answers by ending the process. And the interface is to be replaceable
// (design/native-ui.md): until December 2026 the engine itself linked Wails,
// for the one line that emits an event.
var webviewOnly = map[string]bool{
	"SyslogStudio":                  true,
	"SyslogStudio/internal/webview": true,
}

func TestOnlyTheWebviewWindowDependsOnWails(t *testing.T) {
	for pkg, deps := range modulePackages(t) {
		if webviewOnly[pkg] {
			continue
		}
		for _, dep := range deps {
			if strings.HasPrefix(dep, "github.com/wailsapp/") {
				t.Errorf("%s depends on %s: only the root package and internal/webview may", pkg, dep)
				break
			}
		}
	}
}

// modulePackages lists every package of the module with all its dependencies,
// test files left out. -e, because the root package embeds frontend/dist,
// which a checkout does not have until the interface is built: listed with an
// error, its imports are still read.
func modulePackages(t *testing.T) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-e", "-f", `{{.ImportPath}} {{join .Deps " "}}`, "SyslogStudio/...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	pkgs := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			pkgs[fields[0]] = fields[1:]
		}
	}
	if len(pkgs) < 20 || pkgs["SyslogStudio/internal/engine"] == nil {
		t.Fatalf("go list found %d packages, the engine's not among them: the rule checks nothing", len(pkgs))
	}
	return pkgs
}
