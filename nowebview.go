//go:build nowebview

package main

import "SyslogStudio/internal/app"

// withWebview says this build was made without the webview: no Wails, no
// WebKit, no frontend/dist to build first. The window is the native one
// whatever the command line asks, which is what SyslogStudio becomes at the
// end of design/native-ui.md. Until then CI builds it to prove nothing else
// needs the webview.
const withWebview = false

// Nothing to read the classic window's preferences with: "" is no argument.
const handOverArg = "\x00"

func handOver(string) error    { return nil }
func runHandOver(string) error { return nil }

func runWebview(app.Options) error { panic("unreachable: built without the webview") }
