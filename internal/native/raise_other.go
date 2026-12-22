//go:build windows || darwin

package native

import gioapp "gioui.org/app"

func raisable(gioapp.ViewEvent) bool { return true }
