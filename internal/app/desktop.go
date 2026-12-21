package app

import "errors"

// Desktop is what the application asks of the window it is shown in: saying
// that something happened, the system's file dialogs, the browser, showing and
// hiding the window, quitting.
//
// The application knows no window. internal/webview implements Desktop over
// the Wails runtime, and a window drawn without a webview implements it over
// its own (design/native-ui.md). A test runs with none at all, which is why
// every use goes through a method below that checks.
type Desktop interface {
	// Emit says something happened to whatever the window draws, by the event
	// names the renderer listens to. It makes a Desktop the engine's
	// event.EventEmitter.
	Emit(name string, data ...interface{})
	// OpenFile, OpenDirectory and SaveFile ask the person for a path; a dialog
	// they dismiss is an empty answer and no error.
	OpenFile(FileDialog) (string, error)
	OpenDirectory(FileDialog) (string, error)
	SaveFile(FileDialog) (string, error)
	// OpenURL opens an address in the person's browser.
	OpenURL(url string)
	// Show brings the window back, from the tray or from behind others; Hide
	// puts it away without ending anything; ShowMinimised leaves it where the
	// taskbar can bring it back, for a hidden start that found no tray.
	Show()
	Hide()
	ShowMinimised()
	// Quit ends the application, whatever closing the window would do.
	Quit()
}

// FileDialog is what a file dialog shows.
type FileDialog struct {
	Title           string
	DefaultFilename string
	Filters         []FileFilter
}

// FileFilter is one choice of a dialog's file types: "PEM Files" and
// "*.pem;*.crt".
type FileFilter struct {
	DisplayName string
	Pattern     string
}

// errNoWindow is what a call that needs the window answers without one.
var errNoWindow = errors.New("no window")

// emit says something happened, if a window is there to show it.
func (a *App) emit(name string, data ...interface{}) {
	if a.desk != nil {
		a.desk.Emit(name, data...)
	}
}

func (a *App) openFile(d FileDialog) (string, error) {
	if a.desk == nil {
		return "", errNoWindow
	}
	return a.desk.OpenFile(d)
}

func (a *App) openDirectory(d FileDialog) (string, error) {
	if a.desk == nil {
		return "", errNoWindow
	}
	return a.desk.OpenDirectory(d)
}

func (a *App) saveFile(d FileDialog) (string, error) {
	if a.desk == nil {
		return "", errNoWindow
	}
	return a.desk.SaveFile(d)
}
