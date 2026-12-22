# A native interface, without a webview

What it is for: drawing SyslogStudio's interface in Go with [Gio](https://gioui.org), and retiring Wails, Svelte,
Node and WebKitGTK. SnmpLens made the same move in December 2026 (its `design/native-ui.md`), and this plan reuses
what it found and part of what it built. Each step is a pull request, ticked here when it is merged.

## Why

- 29 of the 73 pull requests Dependabot had opened by 2026-12-21 were the webview's; its lockfile holds 135 npm packages.
- The search exists twice, in `internal/search` and `frontend/src/lib/search.ts`, held together by golden files. A
  window written in Go calls the first.
- The Linux packages would stop depending on WebKitGTK.

## Decisions

- **One executable, two windows** during the transition, one started per process. Gio and Wails cannot share a
  window on all three systems.
- **The components are copied from SnmpLens** (theme, buttons, table, dialogs, icons, translations), and become a
  shared module once they have settled.
- **The look stays SyslogStudio's**, so that one thing changes at a time.
- **The log view comes first**: it is the page the application exists for, and the riskiest to draw.

## Order

- [x] **1. The application apart from its window.** `internal/app` asks its window through `app.Desktop` and is
  driven through a `Lifecycle` nothing binds; `internal/webview` holds Wails; `internal/layering` keeps it there;
  `internal/app/testdata/bound.txt` shows that what the renderer can call did not change.
- [x] **2. The interface's preferences in Go.** The ten localStorage keys — theme, language, time zone, columns,
  saved filters and the rest — in files both windows read (`internal/app/preferences.go`, `lib/persist.ts`). Released early, so that they have moved before the window
  changes.
- [x] **3. The native window's base.** `SyslogStudio ui`: the components (`internal/native/kit`), the eight
  languages, the listeners' controls, the sidebar and the status bar, over pages that say they are not drawn yet. The
  webview stays the window SyslogStudio opens. A build without Wails in CI (`-tags nowebview`).
- [x] **4. The log, live and history.** The table gains what SnmpLens's lacks: columns resized, rows grouped, a sort
  left to SQLite. The search is `internal/search`'s, called directly. Tried by a person under a sustained flow and on a
  large database before going on. Left to step 5, with the pages they open: a message's "create an alert" and "how
  this device is read", and the import.
- [ ] **5. The other pages**, in five pull requests: statistics and alerts; routing and the simulator; settings,
  sources and retention; TLS, encryption and unlocking; backups, import, the service and updates. *Written, waiting
  to be merged.*
- [ ] **6. The window and the system**: tray, hidden start, closing, single instance, notifications. Gio cannot hide
  a window: it is closed and opened again over the same application. One window per data directory, of either kind
  (`internal/app/instance.go`). *Written, waiting to be merged.*
- [ ] **7. The native window by default**, the webview a choice in the settings, with a way to report a problem
  (`internal/windowpref`). The first start after an update from 1.11 opens the webview once more, for the preferences
  only it can read. *Written, waiting to be merged; released only once it was tried on the three systems.*
- [ ] **8. The webview removed**, once what was reported is fixed. The site's demo in WebAssembly, its captures from
  the native renderer.

## What it costs

- **Screen readers**: Gio offers them nothing on the desktop. While one runs, the webview opens; step 8 waits for an
  answer to this.
- **Dropping a file on the window**: Gio does not deliver it, so an import goes through the dialog.
- **A server without a screen** still needs the libraries Gio links (EGL, Wayland, X11), lighter than WebKitGTK.
