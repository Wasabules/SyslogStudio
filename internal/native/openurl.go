package native

import (
	"log/slog"
	"os/exec"
	"runtime"
	"strings"
)

// openURL opens a web address in the person's browser. Only a web address: the
// system's opener runs whatever handler a scheme names, and what reaches here
// may come from a release's metadata.
func openURL(url string) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		slog.Warn("not opening what is not a web address", "url", url)
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		slog.Warn("could not open the browser", "error", err)
		return
	}
	go func() { _ = cmd.Wait() }()
}
