//go:build nowebview

package main

import "SyslogStudio/internal/app"

// withWebview says this build was made without the webview: no Wails, no
// WebKit, no frontend/dist to build first. The window is the native one
// whatever the command line asks, which is what SyslogStudio becomes at the
// end of design/native-ui.md. Until then CI builds it to prove nothing else
// needs the webview, and nobody is given it: it does not draw the pages.
const withWebview = false

func runWebview(app.Options) error { panic("unreachable: built without the webview") }
