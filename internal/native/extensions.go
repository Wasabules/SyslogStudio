//go:build windows || darwin

package native

import (
	"strings"

	"SyslogStudio/internal/app"
)

// extensionsOf is the extensions a filter names, without the dot: "csv" for
// "*.csv". A pattern that names no extension ("*", "*.*") names none.
func extensionsOf(f app.FileFilter) []string {
	var out []string
	for _, p := range patternsOf(f) {
		ext, ok := strings.CutPrefix(p, "*.")
		if !ok || ext == "" || strings.ContainsAny(ext, "*?[]./\\") {
			continue
		}
		out = append(out, ext)
	}
	return out
}
