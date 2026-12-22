package native

import (
	"image"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/icon"
	"SyslogStudio/internal/native/kit"
)

// closeDialog asks what closing the window means (CloseDialog.svelte): a
// syslog receiver is a thing one wants left running, so the application asks
// rather than stop collecting without saying so, or leave a process nobody
// knows is there.
type closeDialog struct {
	dlg                      kit.Dialog
	list                     widget.List
	open, tray, always       bool
	background, exit, cancel widget.Clickable
	f                        form
}

// askClose opens the dialog, once it is known whether there is a tray to come
// back from.
func (u *ui) askClose() {
	ask(u, u.app.IsTrayAvailable, func(tray bool) {
		d := &u.closing
		d.open, d.tray, d.always = true, tray, false
	})
}

// choose ends the dialog. The choice is recorded before it is acted on:
// quitting does not come back to finish this.
func (d *closeDialog) choose(u *ui, action models.CloseAction, do func()) {
	d.open = false
	always := d.always
	go func() {
		if always {
			u.app.SetCloseAction(string(action))
		}
		do()
	}()
}

func (d *closeDialog) layout(gtx C, u *ui) {
	if !d.open {
		return
	}
	d.f.begin()
	if d.background.Clicked(gtx) {
		d.choose(u, models.CloseBackground, u.app.HideToBackground)
	}
	if d.exit.Clicked(gtx) {
		d.choose(u, models.CloseQuit, u.app.QuitApplication)
	}
	cancelled := d.cancel.Clicked(gtx)
	question, hint := "close.question", "close.backgroundNoTrayHint"
	if u.s.status.Running {
		question = "close.questionRunning"
	}
	if d.tray {
		hint = "close.backgroundHint"
	}
	d.list.Axis = layout.Vertical
	closed := u.modal(gtx, &d.dlg, u.tr.T("close.title"), 440, &d.list, []layout.Widget{
		u.para(u.tr.T(question)),
		u.choice(&d.background, "to-tray", u.tr.T("close.background"), u.tr.T(hint), true),
		u.choice(&d.exit, "log-out", u.tr.T("close.quit"), u.tr.T("close.quitHint"), false),
		d.f.tick(u, "always", &d.always, u.tr.T("close.remember")),
		u.hint(u.tr.T("close.rememberHint")),
	}, atRight(u.th.Button(&d.cancel, kit.Tertiary, u.tr.T("close.cancel")).Layout))
	if cancelled || closed {
		d.open = false
		go u.app.CancelClose()
	}
}

// choice is a button that says what choosing it does.
func (u *ui) choice(click *widget.Clickable, glyph, name, hint string, first bool) layout.Widget {
	return func(gtx C) D {
		gtx.Constraints.Min.X = gtx.Constraints.Max.X
		return click.Layout(gtx, func(gtx C) D {
			border := u.th.C.Border
			if first || click.Hovered() {
				border = u.th.C.Accent
			}
			const radius unit.Dp = 6
			dims := layout.Background{}.Layout(gtx, func(gtx C) D {
				r := image.Rectangle{Max: gtx.Constraints.Min}
				if click.Hovered() {
					kit.Fill(gtx, u.th.C.Hover(), r, gtx.Dp(radius))
				}
				kit.Outline(gtx, border, r, gtx.Dp(radius), gtx.Dp(1))
				return D{Size: r.Max}
			}, func(gtx C) D {
				return layout.UniformInset(12).Layout(gtx, func(gtx C) D {
					return layout.Flex{Alignment: layout.Start}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return icon.Layout(gtx, glyph, 18, u.th.C.Accent) }),
						layout.Rigid(layout.Spacer{Width: 12}.Layout),
						layout.Flexed(1, column(4,
							u.th.Label(13, u.th.C.Text, name).Bold().Layout,
							u.th.Label(12, u.th.C.Muted, hint).Wrapped(6).Layout)))
				})
			})
			if gtx.Focused(click) {
				kit.FocusRing(gtx, u.th, dims.Size, gtx.Dp(radius))
			}
			pointer.CursorPointer.Add(gtx.Ops)
			return dims
		})
	}
}
