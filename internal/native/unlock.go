package native

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/text"

	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/storage"
)

// unlockScreen stands in for the application while the database waits for its
// password (UnlockScreen.svelte).
type unlockScreen struct {
	f    form
	mode unlockMode

	password, fresh, again string
	// keyPath is the recovery key's file; hasKey, whether one was made.
	keyPath string
	hasKey  bool
	// leftClear says a session ended without encrypting the database again.
	leftClear bool

	busy     bool
	err      string
	until    time.Time // Locked out until then.
	progress storage.CryptoProgress
	// aimed has the field to type in take the focus, once it is drawn.
	aimed bool
}

type unlockMode int

const (
	byPassword unlockMode = iota
	byKey
	// newPassword follows an unlock by the key: the password was forgotten,
	// so another is asked for before the application opens.
	newPassword
)

// enter asks for what the screen says, as the database is found locked.
func (s *unlockScreen) enter(u *ui) {
	*s = unlockScreen{}
	type found struct {
		clear, key bool
		wait       int
	}
	ask(u, func() found {
		return found{u.app.IsDatabaseLeftClear(), u.app.GetRecoveryKey().Set, u.app.GetUnlockLockoutSeconds()}
	}, func(a found) {
		s.leftClear, s.hasKey = a.clear, a.key
		s.lockOut(a.wait)
	})
}

func (s *unlockScreen) lockOut(seconds int) {
	s.until = time.Time{}
	if seconds > 0 {
		s.until = time.Now().Add(time.Duration(seconds) * time.Second)
	}
}

func (s *unlockScreen) turn(m unlockMode) {
	s.mode, s.err, s.password, s.keyPath, s.aimed = m, "", "", "", false
}

func (s *unlockScreen) unlock(u *ui) {
	if s.busy || s.password == "" || time.Now().Before(s.until) {
		return
	}
	password := s.password
	s.busy, s.err, s.progress = true, "", storage.CryptoProgress{}
	go func() {
		err := u.app.UnlockDatabase(password)
		if err == nil {
			u.opened(s)
			return
		}
		wait := u.app.GetUnlockLockoutSeconds()
		u.box.post(func() {
			s.busy, s.password, s.err, s.aimed = false, "", err.Error(), false
			s.lockOut(wait)
		})
	}()
}

func (s *unlockScreen) unlockByKey(u *ui) {
	if s.busy || s.keyPath == "" {
		return
	}
	path := s.keyPath
	s.busy, s.err, s.progress = true, "", storage.CryptoProgress{}
	u.do(func() error { return u.app.UnlockWithRecoveryKeyFile(path) }, func(err error) {
		s.busy = false
		if err != nil {
			s.err = err.Error()
			return
		}
		s.turn(newPassword)
	})
}

func (s *unlockScreen) reset(u *ui) {
	switch {
	case s.busy:
		return
	case s.fresh == "":
		s.err = u.tr.T("encryption.passwordRequired")
		return
	case s.fresh != s.again:
		s.err = u.tr.T("encryption.passwordMismatch")
		return
	}
	password := s.fresh
	s.busy, s.err = true, ""
	go func() {
		err := u.app.ResetEncryptionPassword(password)
		if err == nil {
			u.opened(s)
			return
		}
		u.box.post(func() { s.busy, s.err = false, err.Error() })
	}()
}

// opened shows the application over its database, and forgets what was typed.
func (u *ui) opened(s *unlockScreen) {
	u.reload(false)
	u.box.post(func() { *s = unlockScreen{} })
}

// phases are what the engine says it is at, while it opens the database.
var phases = map[string]string{
	"reading": "encryption.progressReading", "deriving": "encryption.progressDeriving",
	"decrypting": "encryption.progressDecrypting", "writing": "encryption.progressWriting",
	"initializing": "encryption.progressInitializing", "indexing": "encryption.progressIndexing",
	"done": "encryption.progressDone",
}

func (s *unlockScreen) layout(gtx C, u *ui) D {
	f, t, c := &s.f, u.tr.T, u.th.C
	entered := f.submitted()
	f.begin()

	wait := int(math.Ceil(s.until.Sub(gtx.Now).Seconds()))
	problem := s.err
	if wait > 0 {
		problem = t("encryption.lockedOutSeconds", "seconds", wait)
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(time.Second)})
	} else if !s.until.IsZero() {
		s.until, s.err, problem, s.aimed = time.Time{}, "", "", false
	}
	f.off = s.busy || wait > 0

	middle := func(w layout.Widget) layout.Widget {
		return func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return layout.N.Layout(gtx, w)
		}
	}
	centred := func(s kit.LabelStyle) layout.Widget {
		return func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Constraints.Max.X
			return s.Aligned(text.Middle).Layout(gtx)
		}
	}
	say := func(s string) layout.Widget { return centred(u.th.Label(13, c.TextLight, s).Wrapped(8)) }
	act := func(name, label string, disabled bool, do func()) layout.Widget {
		if entered && !disabled {
			u.box.post(do)
		}
		return middle(f.big(u, name, kit.Primary, label, disabled, do))
	}
	other := func(name, label string, do func()) layout.Widget {
		return middle(f.small(u, name, kit.Ghost, label, s.busy, do))
	}
	aim := "password"
	parts := []layout.Widget{
		middle(func(gtx C) D { return icon.Layout(gtx, "lock", 48, c.Accent) }),
		centred(u.th.Label(20, c.Text, appName).Bold()),
	}
	bar := orNil(s.busy && phases[s.progress.Phase] != "", s.bar(u))
	var body []layout.Widget
	unlocking := func(idle string) string { return t(either(s.busy, "encryption.unlocking", idle)) }
	switch s.mode {
	case byPassword:
		body = []layout.Widget{
			say(t("encryption.unlockMessage")),
			orNil(s.leftClear, u.note(kit.StateWarn, t("encryption.leftClear"))),
			f.secret(u, "password", &s.password, t("encryption.password")),
			orNil(problem != "", u.note(kit.StateBad, problem)), bar,
			act("unlock", unlocking("encryption.unlock"), f.off || s.password == "", func() { s.unlock(u) }),
			orNil(s.hasKey, other("bykey", t("recovery.useKey"), func() { s.turn(byKey) })),
		}
	case byKey:
		aim = ""
		body = []layout.Widget{
			say(t("recovery.hint")),
			middle(f.small(u, "choose", kit.Secondary, t("recovery.chooseKey"), s.busy, func() { s.choose(u) })),
			orNil(s.keyPath != "", say(t("recovery.keyFile", "name", filepath.Base(s.keyPath)))),
			orNil(problem != "", u.note(kit.StateBad, problem)), bar,
			act("unlock", unlocking("recovery.unlock"), s.busy || s.keyPath == "", func() { s.unlockByKey(u) }),
			other("bypassword", t("recovery.usePassword"), func() { s.turn(byPassword) }),
		}
	case newPassword:
		aim = "fresh"
		body = []layout.Widget{
			centred(u.th.Label(14, c.Text, t("recovery.resetTitle")).Bold()),
			say(t("recovery.resetMessage")),
			f.secret(u, "fresh", &s.fresh, t("encryption.newPassword")),
			f.secret(u, "again", &s.again, t("encryption.confirmPassword")),
			orNil(problem != "", u.note(kit.StateBad, problem)),
			act("reset", t("recovery.resetSave"), s.busy, func() { s.reset(u) }),
			other("later", t("recovery.resetLater"), func() {
				s.busy = true
				go u.opened(s)
			}),
		}
	}
	dims := layout.Center.Layout(gtx, func(gtx C) D {
		gtx.Constraints.Max.X = min(gtx.Constraints.Max.X, gtx.Dp(420))
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return u.th.Card(gtx, 28, column(12, append(parts, body...)...))
	})
	if !s.aimed && !f.off && aim != "" {
		s.aimed = true
		gtx.Execute(key.FocusCmd{Tag: &f.fields[aim].ed})
	}
	return dims
}

func (s *unlockScreen) bar(u *ui) layout.Widget {
	p := s.progress
	label := u.tr.T(phases[p.Phase])
	if p.SizeMB >= 1 {
		label += fmt.Sprintf(" (%.0f MB)", p.SizeMB)
	}
	return column(4,
		ends(u.th.Label(12, u.th.C.TextLight, label).Layout, u.th.Label(12, u.th.C.Muted, fmt.Sprintf("%.0f%%", p.Percent)).Layout),
		u.bar(p.Percent/100, 6, u.th.C.Accent))
}

func (s *unlockScreen) choose(u *ui) {
	var path string
	u.do(func() (err error) {
		path, err = u.app.SelectRecoveryKeyFile()
		return err
	}, func(err error) {
		switch {
		case err != nil:
			s.err = err.Error()
		case strings.TrimSpace(path) != "": // Cancelled otherwise.
			s.keyPath, s.err = path, ""
		}
	})
}
