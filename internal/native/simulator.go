package native

import (
	"fmt"
	"math"
	"slices"
	"time"

	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// simulatorPage is Simulator.svelte: traffic made up, and sent.
type simulatorPage struct {
	list   widget.List
	f      form
	loaded bool
	cfg    models.SimulatorConfig
	rate   int
	status models.SimulatorStatus
	// scenario is how long the incident's timeline lasts, in seconds.
	scenario int
	busy     bool
	// problem is why it did not start. It stays under the title: a passing
	// message would be gone before what it names is put right.
	problem string
}

// enter asks for what the page shows. The configuration being written is kept:
// leaving the page for the log and coming back is how a run is watched.
func (p *simulatorPage) enter(u *ui) {
	first := !p.loaded
	ask(u, func() (read simulatorPage) {
		if first {
			read.cfg, read.scenario = u.app.GetSimulatorConfig(), u.app.GetScenarioDurationSeconds()
		}
		read.status = u.app.GetSimulatorStatus()
		return read
	}, func(read simulatorPage) {
		p.status = read.status
		if first && !p.loaded {
			p.loaded, p.cfg, p.scenario = true, read.cfg, read.scenario
			p.cfg.Destinations = slices.Clone(read.cfg.Destinations)
			p.rate = int(math.Round(read.cfg.Rate))
		}
	})
}

func (p *simulatorPage) written() models.SimulatorConfig {
	cfg := p.cfg
	cfg.Rate = float64(p.rate)
	cfg.Destinations = slices.Clone(p.cfg.Destinations)
	return cfg
}

func (p *simulatorPage) run(u *ui, work func() error, report func(error)) {
	p.busy = true
	ask(u, func() error {
		err := work()
		status := u.app.GetSimulatorStatus()
		u.box.post(func() { p.status = status })
		return err
	}, func(err error) {
		p.busy = false
		report(err)
	})
}

func (p *simulatorPage) layout(gtx C, u *ui) D {
	f, t, cfg := &p.f, u.tr.T, &p.cfg
	f.begin()
	running := p.status.Running
	f.off = running

	run := f.big(u, "start", kit.Primary, t("simulator.start"), p.busy || !p.loaded || !f.reads(), func() {
		p.problem = ""
		out := p.written()
		p.run(u, func() error { return u.app.StartSimulator(out) }, func(err error) {
			if err != nil {
				p.problem = err.Error()
			}
		})
	})
	if running {
		run = f.big(u, "stop", kit.Danger, t("simulator.stop"), p.busy, func() {
			p.run(u, u.app.StopSimulator, func(err error) {
				if err != nil {
					u.say(err.Error(), kit.StateBad)
				}
			})
		})
	}
	save := f.big(u, "save", kit.Secondary, t("simulator.save"), p.busy || !p.loaded || !f.reads(), func() {
		out := p.written()
		ask(u, func() bool { u.app.SaveSimulatorConfig(out); return true }, func(bool) {
			u.say(t("simulator.saved"), kit.StateGood)
		})
	})
	parts := []layout.Widget{
		ends(column(4, u.th.Label(16, u.th.C.Text, t("simulator.title")).Bold().Layout, u.hint(t("simulator.subtitle"))), line(8, run, save)),
		orNil(p.problem != "", u.note(kit.StateBad, p.problem)),
	}
	if !p.loaded {
		return u.scrolled(gtx, &p.list, 12, parts)
	}
	parts = append(parts, p.live(u))
	if share, known := p.progress(); known {
		parts = append(parts, u.bar(share, 4, u.th.C.Accent))
	}
	parts = append(parts, p.destinations(u))

	mode := []layout.Widget{
		u.heading(t("simulator.traffic")),
		u.labelled(t("simulator.mode"), pick(f, u, "mode", &cfg.Mode,
			[]models.SimulatorMode{models.SimModeContinuous, models.SimModeBurst, models.SimModeScenario, models.SimModeAlertTest},
			[]string{t("simulator.mode_continuous"), t("simulator.mode_burst"), t("simulator.mode_scenario"), t("simulator.mode_alertTest")}, 240)),
		u.labelled(t("simulator.format"), pick(f, u, "format", &cfg.Format, []string{"rfc5424", "rfc3164"}, []string{"RFC 5424", "RFC 3164 (BSD)"}, 240)),
	}
	if cfg.Mode != models.SimModeAlertTest && cfg.Mode != models.SimModeScenario {
		mode = append(mode, u.labelled(t("simulator.profile"), pick(f, u, "profile", &cfg.Profile,
			[]models.SimulatorProfile{models.SimProfileQuiet, models.SimProfileNormal, models.SimProfileStressed, models.SimProfileCritical},
			[]string{t("simulator.profile_quiet"), t("simulator.profile_normal"), t("simulator.profile_stressed"), t("simulator.profile_critical")}, 240)))
	}
	switch cfg.Mode {
	case models.SimModeContinuous:
		mode = append(mode,
			u.labelled(t("simulator.rateLabel"), f.figure(u, "rate", &p.rate, 1, 50000, wide(130))),
			u.labelled(t("simulator.duration"), f.figure(u, "duration", &cfg.DurationSeconds, 0, 1_000_000, wide(130))))
	case models.SimModeBurst:
		mode = append(mode, u.labelled(t("simulator.count"), f.figure(u, "count", &cfg.Count, 1, 5_000_000, wide(130))))
	}
	mode = append(mode, u.hint(t("simulator.modeHint_"+string(cfg.Mode))))

	random := t("simulator.random")
	return u.scrolled(gtx, &p.list, 12, append(parts,
		u.card(column(8, mode...)),
		u.card(column(8,
			u.heading(t("simulator.content")),
			u.labelled(t("simulator.hostnameOverride"), f.text(u, "hostname", &cfg.Hostname, random)),
			u.labelled(t("simulator.appOverride"), f.text(u, "app", &cfg.AppName, random)),
			u.labelled(t("simulator.customMessage"), f.text(u, "custom", &cfg.CustomMessage, t("simulator.customPlaceholder"), off(cfg.Mode == models.SimModeAlertTest))),
			u.hint(t("simulator.contentHint")))),
	))
}

// live is what the run has done so far.
func (p *simulatorPage) live(u *ui) layout.Widget {
	c, s := u.th.C, p.status
	stat := func(key, value string, bad bool) layout.Widget {
		col := c.Text
		if bad {
			col = c.Bad
		}
		return column(2, u.th.Label(11, c.Muted, u.tr.T(key)).Layout, u.th.Label(18, col, value).Bold().Layout)
	}
	return u.card(column(8,
		sideBySide(12, 90,
			stat("simulator.sent", u.number(int(s.Sent)), false),
			stat("simulator.failed", u.number(int(s.Failed)), s.Failed > 0),
			stat("simulator.rate", fmt.Sprintf("%.1f/s", s.RatePerSec), false),
			stat("simulator.elapsed", fmt.Sprintf("%ds", s.ElapsedMs/1000), false)),
		orNil(s.Phase != "", u.th.Label(12, c.Accent, s.Phase).Layout)))
}

// progress is how far a run with a known end has gone.
func (p *simulatorPage) progress() (float64, bool) {
	s, cfg := p.status, p.cfg
	if !s.Running {
		return 0, false
	}
	to := 0
	for _, d := range cfg.Destinations {
		if d.Enabled {
			to++
		}
	}
	elapsed := float64(s.ElapsedMs) / 1000
	switch {
	case s.Mode == models.SimModeBurst && cfg.Count*to > 0:
		return float64(s.Sent) / float64(cfg.Count*to), true
	case s.Mode == models.SimModeScenario && p.scenario > 0:
		return elapsed / float64(p.scenario), true
	case s.Mode == models.SimModeContinuous && cfg.DurationSeconds > 0:
		return elapsed / float64(cfg.DurationSeconds), true
	}
	return 0, false
}

func (p *simulatorPage) destinations(u *ui) layout.Widget {
	f, t, c := &p.f, u.tr.T, u.th.C
	parts := []layout.Widget{u.heading(t("simulator.destinations"))}
	for i := range p.cfg.Destinations {
		d := &p.cfg.Destinations[i]
		k := d.ID + "."
		about := []layout.Widget{
			f.tick(u, k+"enabled", &d.Enabled, ""),
			fixed(150, f.text(u, k+"name", &d.Name, t("simulator.destName"))),
			fixed(190, f.text(u, k+"host", &d.Host, t("simulator.destHost"), wrong(d.Enabled && d.Host == ""))),
			fixed(80, f.figure(u, k+"port", &d.Port, 1, 65535)),
			fixed(90, pick(f, u, k+"protocol", &d.Protocol, protocols, protocolNames, 90)),
		}
		if d.Protocol == "tls" {
			about = append(about, u.tipped(member(&f.tips, k+"skip"), t("simulator.skipVerifyHint"),
				f.tick(u, k+"skip", &d.InsecureSkipVerify, t("simulator.skipVerify"))))
		}
		failure := ""
		for _, s := range p.status.Destinations {
			if s.ID != d.ID {
				continue
			}
			failure = s.LastError
			col, said := c.Muted, u.number(int(s.Sent))
			if s.Connected {
				col = c.Good
			}
			if s.Failed > 0 {
				col, said = c.Bad, said+" · "+u.number(int(s.Failed))+" ✕"
			}
			about = append(about, u.th.Code(11, col, said).Layout)
		}
		id := d.ID
		parts = append(parts,
			ends(faded(!d.Enabled, line(8, about...)), f.cross(u, k+"remove", t("simulator.removeDest"), f.off, func() {
				p.cfg.Destinations = slices.DeleteFunc(slices.Clone(p.cfg.Destinations), func(o models.SimulatorDestination) bool { return o.ID == id })
			})),
			orNil(failure != "", u.th.Label(11, c.Bad, failure).Wrapped(3).Layout))
	}
	parts = append(parts, line(0, f.small(u, "add", kit.Secondary, "+ "+t("simulator.addDest"), f.off, func() {
		p.cfg.Destinations = append(slices.Clone(p.cfg.Destinations), models.SimulatorDestination{
			ID: fmt.Sprintf("dest-%d", time.Now().UnixNano()), Host: "127.0.0.1", Port: 1514, Protocol: "udp",
			Enabled: true, InsecureSkipVerify: true,
		})
	})))
	return u.card(column(8, parts...))
}
