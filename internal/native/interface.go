package native

import (
	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/windowpref"
)

// This window is the one SyslogStudio opens, and the classic one is kept
// beside it for whoever meets a problem here until it is fixed
// (internal/windowpref). What this window says of that: the welcome, once, and
// the choice in the settings, with a way to report the problem.

// interfaceChoice is the choice in the settings (InterfaceSettings.svelte).
type interfaceChoice struct {
	is      app.InterfaceChoice
	leaving bool
}

func (c *interfaceChoice) enter(u *ui) {
	read(u, u.app.GetInterface, func(is app.InterfaceChoice) { c.is = is })
}

func (c *interfaceChoice) parts(u *ui, f *form) []layout.Widget {
	t := u.tr.T
	hint := "interface.nativeHint"
	if c.is.Window == string(windowpref.WebView) {
		hint = "interface.classicHint"
	}
	report := f.small(u, "report", kit.Secondary, t("interface.report"), false, func() { u.report(c.is) })
	if !c.is.Webview {
		return []layout.Widget{
			u.labelled(t("interface.title"), u.hint(t("interface.nativeOnly"))),
			u.labelled("", line(12, u.hint(t("interface.reportHint")), report)),
		}
	}
	return []layout.Widget{
		u.labelled(t("interface.title"), taken(pick(f, u, "window", &c.is.Window,
			[]string{string(windowpref.Native), string(windowpref.WebView)}, []string{t("interface.native"), t("interface.classic")}, 320),
			&c.is.Window, func(w string) {
				u.save(func() error { return u.app.SetInterface(w) }, func(err error) {
					if err != nil {
						u.say(err.Error(), kit.StateBad)
					}
					c.enter(u)
				})
			})),
		u.labelled("", u.hint(t(hint))),
		orNil(c.is.Window != c.is.Running, u.labelled("", line(12, u.hint(t("interface.nextStart")),
			f.small(u, "restart", kit.Primary, t("interface.restart"), c.leaving, func() { c.restart(u) })))),
		u.labelled("", line(12, u.hint(t("interface.reportHint")), report)),
	}
}

// restart opens the window chosen in this one's place. When it worked nothing
// comes after it.
func (c *interfaceChoice) restart(u *ui) {
	c.leaving = true
	// After the choice itself, which may still be on its way.
	u.saves.add(func() {
		if err := u.app.RestartInterface(); err != nil {
			u.box.post(func() {
				c.leaving = false
				u.say(u.tr.T("interface.restartFailed", "error", err.Error()), kit.StateBad)
			})
		}
	})
}

// report opens the issue form in the browser.
func (u *ui) report(is app.InterfaceChoice) { go u.app.OpenURL(is.Report) }

// welcomeDialog is what this window opens with the first time it is the one
// SyslogStudio opens.
type welcomeDialog struct {
	dlg    kit.Dialog
	list   widget.List
	f      form
	open   bool
	choice interfaceChoice
}

// introduce opens the welcome, unless it was read already. From another
// goroutine than the one that draws, once the application answers.
func (u *ui) introduce() {
	if is := u.app.GetInterface(); !is.Welcomed {
		u.box.post(func() { u.welcome.open, u.welcome.choice.is = true, is })
	}
}

func (d *welcomeDialog) layout(gtx C, u *ui) {
	if !d.open {
		return
	}
	t := u.tr.T
	d.f.begin()
	d.list.Axis = layout.Vertical
	// Read once, whatever was answered.
	done := func() {
		d.open = false
		u.save(u.app.SetInterfaceWelcomed, nil)
	}
	closed := u.modal(gtx, &d.dlg, t("interface.welcomeTitle"), 560, &d.list, []layout.Widget{
		u.para(t("interface.welcomeBody")),
		u.para(t("interface.welcomeProblem")),
	}, atRight(line(8,
		d.f.big(u, "report", kit.Tertiary, t("interface.report"), false, func() { u.report(d.choice.is) }),
		orNil(d.choice.is.Webview, d.f.big(u, "classic", kit.Tertiary, t("interface.welcomeClassic"), d.choice.leaving, func() {
			u.save(func() error {
				if err := u.app.SetInterfaceWelcomed(); err != nil {
					return err
				}
				return u.app.SetInterface(string(windowpref.WebView))
			}, func(err error) {
				if err != nil {
					u.say(err.Error(), kit.StateBad)
					return
				}
				d.choice.restart(u)
			})
		})),
		d.f.big(u, "ok", kit.Primary, t("interface.welcomeOk"), false, done))))
	if closed {
		done()
	}
}
