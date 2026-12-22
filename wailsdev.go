//go:build dev && !bindings && !nowebview

package main

// `wails dev`, to work on the frontend: it opens the window that draws it
// whatever the settings choose.
const (
	generatingBindings = false
	webviewOnly        = true
)
