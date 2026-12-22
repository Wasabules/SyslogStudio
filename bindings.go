//go:build bindings && !nowebview

package main

// The build `wails build` and `wails dev` compile with the bindings tag and
// run once, to write frontend/wailsjs. Only the webview's path writes them.
const (
	generatingBindings = true
	webviewOnly        = true
)
