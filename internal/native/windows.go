package native

import (
	"slices"
	"sync"

	"gioui.org/io/system"
)

// The window comes and goes; the application stays. Hiding closes the window
// and not the application: Gio cannot hide a window, and Wayland has no such
// thing. The tray's "Open SyslogStudio", another launch of the executable, or
// a hidden start that finds no tray, opens a new one over the same state.

// gioWindow is what windows asks of Gio's window.
type gioWindow interface {
	Perform(system.Action)
	Invalidate()
}

// windows is the window as it is now — nil while the application runs with
// none — and what is asked of it from any goroutine. Only the goroutine that
// draws acts on it: Gio's Perform touches the window's state with no lock on
// Linux, so what others ask waits in asked for that goroutine to do.
type windows struct {
	mu sync.Mutex
	w  gioWindow
	// asked are the actions waiting for the goroutine that draws.
	asked []system.Action
	// focused is whether the window is the one in front, and fixed whether it
	// is on a desktop that lets no window raise itself: Wayland.
	focused, fixed bool
	// quitting is the application ending, hiding the window closing alone, and
	// want that one is to open, small in the taskbar rather than in front.
	quitting, hiding, want, small bool
	// poke wakes run while no window is open: something is asked, or there is
	// work for the goroutine that draws.
	poke chan struct{}
}

func newWindows() *windows { return &windows{poke: make(chan struct{}, 1)} }

// wake has the goroutine that draws look at what is asked.
func (ws *windows) wake() {
	ws.mu.Lock()
	w := ws.w
	ws.mu.Unlock()
	if w != nil {
		w.Invalidate()
		return
	}
	select {
	case ws.poke <- struct{}{}:
	default:
	}
}

func (ws *windows) change(f func()) {
	ws.mu.Lock()
	f()
	ws.mu.Unlock()
	ws.wake()
}

// show raises the window, or opens one. Where no window may raise itself, one
// that is behind others is closed and opened again: a new window is the only
// one Wayland puts in front.
func (ws *windows) show() {
	ws.change(func() {
		switch {
		case ws.w == nil || ws.hiding:
			ws.want, ws.small = true, false
		case !ws.fixed:
			ws.asked = append(ws.asked, system.ActionRaise)
		case !ws.focused:
			ws.want, ws.small = true, false
			ws.asked = append(ws.asked, system.ActionClose)
		}
	})
}

// hide closes the window and leaves the application running.
func (ws *windows) hide() {
	ws.change(func() {
		ws.want = false
		if ws.w != nil {
			ws.hiding = true
			ws.asked = append(ws.asked, system.ActionClose)
		}
	})
}

// minimise leaves the window where the taskbar can bring it back.
func (ws *windows) minimise() {
	ws.change(func() {
		if ws.w == nil {
			ws.want, ws.small = true, true
			return
		}
		ws.asked = append(ws.asked, system.ActionMinimize)
	})
}

// quit ends the application, window or not.
func (ws *windows) quit() {
	ws.change(func() {
		ws.quitting = true
		if ws.w != nil {
			ws.asked = append(ws.asked, system.ActionClose)
		}
	})
}

// closes says whether the window closing is what the application asked for,
// rather than the person, who is to be asked what they mean.
func (ws *windows) closes() bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return ws.quitting || ws.hiding || ws.want
}

// act does what was asked of the window, on the goroutine that draws it.
func (ws *windows) act(w gioWindow) {
	ws.mu.Lock()
	asked := slices.Clone(ws.asked)
	ws.asked = ws.asked[:0]
	ws.mu.Unlock()
	for _, a := range asked {
		w.Perform(a)
	}
}

// is records what the system says of the window.
func (ws *windows) is(focused bool) {
	ws.mu.Lock()
	ws.focused = focused
	ws.mu.Unlock()
}

func (ws *windows) cannotRaise() {
	ws.mu.Lock()
	ws.fixed = true
	ws.mu.Unlock()
}

// run opens windows one after another until the application quits: when quit
// is asked, a window fails, or closes without hide having been asked. hidden
// starts with none, until one is asked for. idle does, while there is no
// window, the work the goroutine that draws is given: what arrives meanwhile
// would pile up otherwise, for as long as the application stays in the tray.
func (ws *windows) run(hidden bool, idle func(), open func(small bool) gioWindow, loop func(gioWindow) error) error {
	ws.mu.Lock()
	ws.want = ws.want || !hidden
	ws.mu.Unlock()
	for {
		if small, ok := ws.wait(idle); !ok {
			return nil
		} else if err := ws.live(open(small), loop); err != nil {
			return err
		}
		ws.mu.Lock()
		on := !ws.quitting && (ws.hiding || ws.want)
		ws.hiding = false
		ws.mu.Unlock()
		if !on {
			return nil
		}
	}
}

// wait returns when a window is wanted, and says no when the application quits.
func (ws *windows) wait(idle func()) (small, ok bool) {
	for {
		ws.mu.Lock()
		want, small, quitting := ws.want, ws.small, ws.quitting
		ws.mu.Unlock()
		if quitting {
			return false, false
		}
		if want {
			return small, true
		}
		<-ws.poke
		idle()
	}
}

// live is one window, from its opening to its end.
func (ws *windows) live(w gioWindow, loop func(gioWindow) error) error {
	ws.mu.Lock()
	ws.w, ws.want, ws.small, ws.focused, ws.fixed, ws.asked = w, false, false, false, false, nil
	ws.mu.Unlock()
	defer func() {
		ws.mu.Lock()
		ws.w, ws.asked = nil, nil
		ws.mu.Unlock()
	}()
	return loop(w)
}
