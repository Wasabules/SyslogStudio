//go:build !nowebview

package main

import (
	"embed"
	"io/fs"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/webview"
)

// withWebview says this build carries the webview window.
const withWebview = true

const handOverArg = webview.HandOverArg

func handOver(dir string) error    { return webview.HandOver(dir) }
func runHandOver(dir string) error { return webview.RunHandOver(dir) }

//go:embed all:frontend/dist
var assets embed.FS

func runWebview(opts app.Options) error {
	distFS, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		return err
	}
	return webview.Run(webview.Options{App: opts, Assets: distFS, Tool: webviewOnly})
}
