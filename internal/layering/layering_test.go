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

// nativeTree is where the window drawn without a webview lives, with what it
// is made of: with the root package, the only ones that may depend on Gio,
// whose Linux half links Wayland and X11 where the service has neither.
const nativeTree = "SyslogStudio/internal/native"

func TestOnlyTheWebviewWindowDependsOnWails(t *testing.T) {
	only(t, modulePackages(t), "github.com/wailsapp/", func(pkg string) bool { return webviewOnly[pkg] })
}

func TestOnlyTheNativeWindowDependsOnGio(t *testing.T) {
	only(t, modulePackages(t), "gioui.org/", func(pkg string) bool {
		return pkg == "SyslogStudio" || pkg == nativeTree || strings.HasPrefix(pkg, nativeTree+"/")
	})
}

// Built with nowebview the executable carries no Wails at all, which is what
// it becomes once the webview is removed.
func TestWithoutTheWebviewTheExecutableHasNoWails(t *testing.T) {
	only(t, modulePackages(t, "-tags", "nowebview"), "github.com/wailsapp/", func(pkg string) bool {
		return pkg == "SyslogStudio/internal/webview"
	})
}

func only(t *testing.T, pkgs map[string][]string, prefix string, allowed func(pkg string) bool) {
	t.Helper()
	for pkg, deps := range pkgs {
		if allowed(pkg) {
			continue
		}
		for _, dep := range deps {
			if strings.HasPrefix(dep, prefix) {
				t.Errorf("%s depends on %s, and may not", pkg, dep)
				break
			}
		}
	}
}

// modulePackages lists every package of the module with all its dependencies,
// test files left out. -e, because the root package embeds frontend/dist,
// which a checkout does not have until the interface is built: listed with an
// error, its imports are still read.
func modulePackages(t *testing.T, flags ...string) map[string][]string {
	t.Helper()
	args := append([]string{"list", "-e"}, flags...)
	cmd := exec.Command("go", append(args, "-f", `{{.ImportPath}} {{join .Deps " "}}`, "SyslogStudio/...")...)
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
