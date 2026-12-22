//go:build (bindings || dev) && !nowebview

package main

// webviewOnly says this is a build the webview's own tools make: `wails build`
// compiles one with the bindings tag and runs it once, to write
// frontend/wailsjs, and `wails dev` one with the dev tag, to work on the
// frontend. Both take the webview's path, whatever the settings choose.
const webviewOnly = true
