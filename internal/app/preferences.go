package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"SyslogStudio/internal/vault"
)

// How a person likes the interface — theme, language, time zone, columns, saved
// filters — is kept by Go, one file each in interface/ beside config.json,
// rather than in the webview's localStorage.
//
// A window drawn without the webview (design/native-ui.md) cannot read
// localStorage, and both windows must find the same choices while both exist.
// The renderer reads them all once before it mounts and writes each as it
// changes (frontend/src/lib/persist.ts). What localStorage held is handed over
// the first time, and is still written beside, so that an older version
// installed again finds what was last chosen.
//
// They are not in config.json because the engine acts on none of them, and
// because the service has a config.json of its own: these belong to the person
// at the window, whichever engine it drives.

// preferenceKeys is every preference there is. Any other key is refused: the
// key names a file in the configuration directory, so what the renderer may
// write there is a list somebody chose. persist.ts lists the same keys, and
// frontend/tests/persist.test.ts holds the two together.
var preferenceKeys = []string{
	"theme",
	"locale",
	"timezone",
	"columns",
	"columns-hidden",
	"column-order",
	"detail-width",
	"saved-filters",
	"anonymous",
	"notifications",
}

// maxPreferenceBytes bounds one preference. The largest is the saved filters:
// fifty of them, a few hundred bytes each.
const maxPreferenceBytes = 1 << 20

// preferenceFiles serialises the files: each write goes through one temporary
// name, which two at once would share.
type preferenceFiles struct{ mu sync.Mutex }

func isPreference(key string) bool {
	for _, k := range preferenceKeys {
		if k == key {
			return true
		}
	}
	return false
}

func (a *App) preferencePath(key string) string {
	return filepath.Join(a.prefs.Dir(), "interface", key+".pref")
}

// GetPreferences returns every preference kept, by key, as the renderer wrote
// it. A key that is missing was never chosen.
func (a *App) GetPreferences() (map[string]string, error) {
	if a.prefs.Dir() == "" {
		return nil, errors.New("there is no configuration directory")
	}
	a.prefFiles.mu.Lock()
	defer a.prefFiles.mu.Unlock()
	out := map[string]string{}
	for _, key := range preferenceKeys {
		value, err := readPreference(a.preferencePath(key))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading the preference %s: %w", key, err)
		}
		out[key] = value
	}
	return out, nil
}

// SavePreference keeps one preference, replacing what it was.
func (a *App) SavePreference(key, value string) error {
	if !isPreference(key) {
		return fmt.Errorf("%q is not a preference", key)
	}
	if len(value) > maxPreferenceBytes {
		return fmt.Errorf("the preference %s is %d bytes, more than %d", key, len(value), maxPreferenceBytes)
	}
	if a.prefs.Dir() == "" {
		return errors.New("there is no configuration directory")
	}
	a.prefFiles.mu.Lock()
	defer a.prefFiles.mu.Unlock()
	path := a.preferencePath(key)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return vault.WriteAtomically(path, func(w io.Writer) error {
		_, err := io.WriteString(w, value)
		return err
	})
}

// readPreference reads one file, refusing one larger than SavePreference would
// have written rather than handing it to the renderer.
func readPreference(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxPreferenceBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxPreferenceBytes {
		return "", fmt.Errorf("more than %d bytes", maxPreferenceBytes)
	}
	return string(body), nil
}
