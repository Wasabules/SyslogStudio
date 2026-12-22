package native

import (
	"strings"

	"SyslogStudio/internal/app"
)

// choice is what a file dialog is asked for: a file or several to open, a
// folder, or a file to save to under a name it proposes.
type choice struct {
	title     string
	name      string
	filters   []app.FileFilter
	multiple  bool
	directory bool
	save      bool
}

func choiceOf(d app.FileDialog) choice {
	return choice{title: d.Title, name: d.DefaultFilename, filters: d.Filters}
}

// chooseFile asks for one path: the desktop's FileChooser portal on Linux, the
// common item dialog on Windows, AppleScript's on macOS (chooseFiles, per
// platform). A dialog the person dismissed is no path and no error. It waits
// for them, so it is never called while a frame is drawn.
func chooseFile(c choice) (string, error) {
	paths, err := chooseFiles(c)
	if err != nil || len(paths) == 0 {
		return "", err
	}
	return paths[0], nil
}

// patternsOf is a filter's pattern as the webview's dialogs take it,
// "*.log;*.txt", as a list.
func patternsOf(f app.FileFilter) []string {
	var out []string
	for _, p := range strings.Split(f.Pattern, ";") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
