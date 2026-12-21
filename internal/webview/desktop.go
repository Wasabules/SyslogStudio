package webview

import (
	"context"

	"SyslogStudio/internal/app"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// desktop is app.Desktop over the Wails runtime, which accepts only the
// context it issued: handed any other, it ends the process.
type desktop struct{ ctx context.Context }

var _ app.Desktop = desktop{}

func (d desktop) Emit(name string, data ...interface{}) {
	runtime.EventsEmit(d.ctx, name, data...)
}

func (d desktop) OpenFile(f app.FileDialog) (string, error) {
	return runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{
		Title:           f.Title,
		DefaultFilename: f.DefaultFilename,
		Filters:         filters(f.Filters),
	})
}

func (d desktop) OpenDirectory(f app.FileDialog) (string, error) {
	return runtime.OpenDirectoryDialog(d.ctx, runtime.OpenDialogOptions{
		Title:                f.Title,
		CanCreateDirectories: true,
	})
}

func (d desktop) SaveFile(f app.FileDialog) (string, error) {
	return runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
		Title:           f.Title,
		DefaultFilename: f.DefaultFilename,
		Filters:         filters(f.Filters),
	})
}

func (d desktop) OpenURL(url string) { runtime.BrowserOpenURL(d.ctx, url) }

func (d desktop) Show() {
	runtime.WindowShow(d.ctx)
	runtime.WindowUnminimise(d.ctx)
}

func (d desktop) Hide() { runtime.WindowHide(d.ctx) }

func (d desktop) ShowMinimised() {
	runtime.WindowShow(d.ctx)
	runtime.WindowMinimise(d.ctx)
}

func (d desktop) Quit() { runtime.Quit(d.ctx) }

func filters(fs []app.FileFilter) []runtime.FileFilter {
	out := make([]runtime.FileFilter, 0, len(fs))
	for _, f := range fs {
		out = append(out, runtime.FileFilter{DisplayName: f.DisplayName, Pattern: f.Pattern})
	}
	return out
}
