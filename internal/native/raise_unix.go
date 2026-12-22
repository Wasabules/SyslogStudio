//go:build !windows && !darwin

package native

import gioapp "gioui.org/app"

// raisable says whether the window may put itself in front of others, which
// Wayland leaves to the person.
func raisable(e gioapp.ViewEvent) bool {
	_, wayland := e.(gioapp.WaylandViewEvent)
	return !wayland
}
