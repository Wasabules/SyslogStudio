//go:build !(bindings || dev) || nowebview

package main

const (
	// generatingBindings: see bindings.go.
	generatingBindings = false
	// webviewOnly says this is a build of the webview's own tools (bindings.go,
	// wailsdev.go), which takes the webview's path whatever was chosen.
	webviewOnly = false
)
