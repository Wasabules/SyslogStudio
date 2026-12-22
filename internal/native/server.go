package native

import (
	"fmt"
	"image"
	"image/color"
	"slices"
	"strconv"
	"strings"

	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// serverControls is ServerControls.svelte: starting and stopping, and the
// listeners' settings, which only a stopped server takes.
type serverControls struct {
	toggle  widget.Clickable
	certs   widget.Clickable
	certTip kit.Tip
	udp     listenerControl
	tcp     listenerControl
	tls     listenerControl
	bind    kit.Select
	bindTip kit.Tip
	// binds are the addresses the select offers, in its order; "" is all.
	binds   []string
	sources widget.Editor
	srcTip  kit.Tip
	conns   widget.Editor
	connTip kit.Tip

	// asking is set while a start or a stop is under way: the answer may take
	// a moment from the service, and a second click would undo the first.
	asking bool
	err    string
}

// listenerControl is one protocol's: whether it listens, and its port.
type listenerControl struct {
	on   widget.Bool
	port widget.Editor
}

func (l *listenerControl) set(on bool, port int) {
	l.on.Value = on
	l.port.SetText(strconv.Itoa(port))
}

func (sc *serverControls) init() {
	for _, e := range []*widget.Editor{&sc.udp.port, &sc.tcp.port, &sc.tls.port, &sc.conns} {
		e.SingleLine, e.Filter, e.MaxLen = true, "0123456789", 5
	}
	sc.binds = []string{""}
}

// setStatus takes the server's state, and its settings when they are not ones
// being typed: the application repeats the state without being asked.
func (u *ui) setStatus(st models.ServerStatus) {
	first := u.s.status.Config.UDPPort == 0
	changed := first || st.Running || st.Running != u.s.status.Running
	u.s.status = st
	sc := &u.server
	if changed {
		c := st.Config
		sc.udp.set(c.UDPEnabled, c.UDPPort)
		sc.tcp.set(c.TCPEnabled, c.TCPPort)
		sc.tls.set(c.TLSEnabled, c.TLSPort)
		sc.conns.SetText(strconv.Itoa(c.MaxConnsPerIP))
		sc.sources.SetText(strings.Join(c.AllowedSources, ", "))
	}
	u.offerAddresses(changed)
}

// offerAddresses lists the addresses to listen on: all, the machine's, and the
// one the settings name when the machine no longer has it, so that what was
// chosen is never lost. chosen takes the settings' own rather than keeping
// what the select shows.
func (u *ui) offerAddresses(chosen bool) {
	sc := &u.server
	want := u.s.status.Config.BindAddress
	if !chosen && sc.bind.Selected < len(sc.binds) {
		want = sc.binds[sc.bind.Selected]
	}
	sc.binds = []string{""}
	for _, i := range u.s.interfaces {
		if !slices.Contains(sc.binds, i.IP) {
			sc.binds = append(sc.binds, i.IP)
		}
	}
	if !slices.Contains(sc.binds, want) {
		sc.binds = append(sc.binds, want)
	}
	sc.bind.Selected = slices.Index(sc.binds, want)
}

func (u *ui) addressLabels() []string {
	labels := make([]string, len(u.server.binds))
	for i, ip := range u.server.binds {
		labels[i] = ip
		if ip == "" {
			labels[i] = u.tr.T("server.allInterfaces")
		}
		for _, n := range u.s.interfaces {
			if n.IP == ip {
				labels[i] = fmt.Sprintf("%s (%s)", n.Name, n.IP)
				break
			}
		}
	}
	return labels
}

// number is what a field of figures holds, and whether it is one a port can be.
func number(e *widget.Editor) (int, bool) {
	n, err := strconv.Atoi(e.Text())
	return n, err == nil && n >= 1 && n <= 65535
}

// config is the settings as the controls show them, over the ones the
// application has: the certificates are not chosen here, and must survive.
// ok is false while a figure that counts is not a valid one.
func (u *ui) config() (c models.ServerConfig, ok bool) {
	sc := &u.server
	c, ok = u.s.status.Config, true
	take := func(l *listenerControl, on *bool, port *int) {
		*on = l.on.Value
		if n, good := number(&l.port); good {
			*port = n
		} else if l.on.Value {
			ok = false
		}
	}
	take(&sc.udp, &c.UDPEnabled, &c.UDPPort)
	take(&sc.tcp, &c.TCPEnabled, &c.TCPPort)
	take(&sc.tls, &c.TLSEnabled, &c.TLSPort)
	if n, good := number(&sc.conns); good {
		c.MaxConnsPerIP = n
	} else {
		ok = false
	}
	c.BindAddress = sc.binds[sc.bind.Selected]
	c.AllowedSources = nil
	for _, s := range strings.Split(sc.sources.Text(), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.AllowedSources = append(c.AllowedSources, s)
		}
	}
	return c, ok
}

func (u *ui) updateServer(gtx C) {
	sc := &u.server
	sc.bind.Update(gtx, len(sc.binds))
	if sc.certs.Clicked(gtx) && !u.s.status.Running {
		u.tls.show(u)
	}
	if !sc.toggle.Clicked(gtx) || sc.asking {
		return
	}
	running := u.s.status.Running
	c, ok := u.config()
	if !running && !ok {
		return // The field at fault is drawn as such.
	}
	sc.asking, sc.err = true, ""
	u.saves.add(func() {
		var err error
		if running {
			err = u.app.StopServer()
		} else {
			err = u.app.StartServer(c)
		}
		status := u.app.GetServerStatus()
		u.box.post(func() {
			sc.asking = false
			if err != nil {
				// What was typed stays, to be corrected.
				sc.err = err.Error()
				u.s.status.Running = status.Running
				return
			}
			u.setStatus(status)
		})
	})
}

// serverControls draws the controls, on as many rows as the width needs.
func (u *ui) serverControls(gtx C) D {
	c := u.th.C
	sc := &u.server
	running := u.s.status.Running
	ws := []layout.Widget{
		u.toggleButton,
		func(gtx C) D { return u.listener(gtx, &sc.udp, "UDP") },
		func(gtx C) D { return u.listener(gtx, &sc.tcp, "TCP") },
		func(gtx C) D { return u.listener(gtx, &sc.tls, "TLS") },
	}
	if sc.tls.on.Value {
		// An icon: with its name, the controls take a second row at 1280.
		ws = append(ws, u.tipped(&sc.certTip, u.tr.T("server.tlsConfig"), u.th.IconButton(&sc.certs, "lock").Off(running).Layout))
	}
	ws = append(ws,
		u.tipped(&sc.bindTip, u.tr.T("server.bindAddressHint"),
			u.th.Select(&sc.bind, u.addressLabels()...).Wide(150).Off(running).Layout),
		u.tipped(&sc.srcTip, u.tr.T("server.allowedSourcesHint"),
			u.th.Field(&sc.sources, u.tr.T("server.allowedSources")).Wide(140).Off(running).Layout),
		u.tipped(&sc.connTip, u.tr.T("server.maxConnsPerIPHint"), func(gtx C) D {
			_, good := number(&sc.conns)
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(u.th.Label(12, c.TextLight, u.tr.T("server.maxConnsPerIP")).Layout),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(u.th.Field(&sc.conns, "").Wide(54).Wrong(!good).Off(running).Layout),
			)
		}),
	)
	return kit.Flow(gtx, 10, ws...)
}

// serverProblem says why the server does not run, or does not listen on all it
// should.
func (u *ui) serverProblem(gtx C) D {
	problem := u.server.err
	if problem == "" {
		problem = u.s.status.Error
	}
	if problem == "" {
		return D{}
	}
	c := u.th.C
	return band(gtx, kit.Wash(c.Bad, 0.15), layout.Inset{Left: 12, Right: 12, Top: 5, Bottom: 5},
		u.th.Label(12, c.Bad, u.tr.T("server.error", "error", problem)).Wrapped(3).Layout)
}

// toggleButton is .toggle-btn: a lamp and a verb, in the danger colour while
// pressing it would stop the server.
func (u *ui) toggleButton(gtx C) D {
	c := u.th.C
	click := &u.server.toggle
	word, bg, over, light := u.tr.T("server.start"), c.Fill, c.FillHover, c.OnFill
	if u.s.status.Running {
		word, bg, over, light = u.tr.T("server.stop"), c.BadFill, c.BadFillHover, c.Good
	}
	if u.server.asking {
		gtx = gtx.Disabled()
	}
	return click.Layout(gtx, func(gtx C) D {
		m := op.Record(gtx.Ops)
		dims := layout.Inset{Left: 16, Right: 16, Top: 7, Bottom: 7}.Layout(gtx, func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return lamp(gtx, light, 8) }),
				layout.Rigid(layout.Spacer{Width: 6}.Layout),
				layout.Rigid(u.th.Label(13, c.OnFill, word).Bold().Layout),
			)
		})
		call := m.Stop()
		if click.Hovered() {
			bg = over
		}
		r := image.Rectangle{Max: dims.Size}
		kit.Fill(gtx, bg, r, gtx.Dp(4))
		call.Add(gtx.Ops)
		if gtx.Focused(click) {
			kit.FocusRing(gtx, u.th, dims.Size, gtx.Dp(4))
		}
		pointer.CursorPointer.Add(gtx.Ops)
		return dims
	})
}

func (u *ui) listener(gtx C, l *listenerControl, name string) D {
	running := u.s.status.Running
	_, good := number(&l.port)
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
		layout.Rigid(u.th.Checkbox(&l.on, name).Off(running).Layout),
		layout.Rigid(layout.Spacer{Width: 6}.Layout),
		layout.Rigid(u.th.Field(&l.port, "").Wide(54).Wrong(!good && l.on.Value).Off(running).Layout),
	)
}

// listening is a badge for each protocol that listens.
func (u *ui) listening(gtx C) D {
	c, st := u.th.C, u.s.status
	var row []layout.FlexChild
	for _, l := range []struct {
		on   bool
		name string
		port int
		col  color.NRGBA
	}{
		{st.UDPRunning, "UDP", st.Config.UDPPort, c.Good},
		{st.TCPRunning, "TCP", st.Config.TCPPort, c.Accent},
		{st.TLSRunning, "TLS", st.Config.TLSPort, c.Warn},
	} {
		if st.Running && l.on {
			row = append(row, layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: 6}.Layout(gtx, func(gtx C) D {
					return u.badge(gtx, fmt.Sprintf("%s:%d", l.name, l.port), l.col)
				})
			}))
		}
	}
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx, row...)
}

func (u *ui) badge(gtx C, s string, col color.NRGBA) D {
	m := op.Record(gtx.Ops)
	dims := layout.Inset{Left: 7, Right: 7, Top: 2, Bottom: 2}.Layout(gtx, u.th.Label(unit.Sp(10), col, s).Bold().Layout)
	call := m.Stop()
	kit.Fill(gtx, kit.Wash(col, 0.15), image.Rectangle{Max: dims.Size}, gtx.Dp(3))
	call.Add(gtx.Ops)
	return dims
}

// tipped is w with a tip over it.
func (u *ui) tipped(t *kit.Tip, tip string, w layout.Widget) layout.Widget {
	return func(gtx C) D { return u.th.Tip(t, tip).Layout(gtx, w) }
}
