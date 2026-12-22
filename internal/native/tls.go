package native

import (
	"cmp"
	"slices"
	"strings"

	"gioui.org/layout"
	"gioui.org/widget"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
)

// tlsDialog is TLSConfig.svelte: the certificates of the TLS listener, made
// here step by step, or brought as files.
type tlsDialog struct {
	dlg   kit.Dialog
	open  bool
	tab   kit.Choice
	lists [2]widget.List
	close widget.Clickable
	f     form

	ips      []string
	ca, cert *models.CertInfo
	// caOpts and certOpts are the certificates to make.
	caOpts, certOpts models.CertOptions
	busy             bool
	said, failed     string
}

func (d *tlsDialog) show(u *ui) {
	d.open, d.said, d.failed = true, "", ""
	if d.caOpts.Algorithm == "" {
		d.caOpts = models.CertOptions{Algorithm: "RSA-2048", ValidityDays: 3650, CommonName: "Syslog CA", Organization: appName}
		d.certOpts = models.CertOptions{Algorithm: "RSA-2048", ValidityDays: 3650, Organization: appName, DNSNames: []string{"localhost"}}
	}
	type found struct {
		ips      []string
		ca, cert *models.CertInfo
	}
	one := func(get func() (models.CertInfo, error)) *models.CertInfo {
		if info, err := get(); err == nil {
			return &info
		}
		return nil // Not made yet.
	}
	ask(u, func() found {
		return found{u.app.GetLocalIPs(), one(u.app.GetCACertInfo), one(u.app.GetServerCertInfo)}
	}, func(a found) {
		d.ips, d.ca, d.cert = a.ips, a.ca, a.cert
		if len(d.certOpts.IPAddresses) == 0 {
			d.certOpts.IPAddresses = slices.Clone(a.ips)
		}
	})
}

// run does what takes a while, or asks for a file, and shows how it ended.
func (d *tlsDialog) run(u *ui, work func() (done string, then func(), err error)) {
	d.busy, d.said, d.failed = true, "", ""
	go func() {
		done, then, err := work()
		u.box.post(func() {
			d.busy = false
			if err != nil {
				d.failed = err.Error()
				return
			}
			d.said = done
			if then != nil {
				then()
			}
		})
	}()
}

// saveServer changes the listeners' settings and keeps them at once: until the
// next start, they would be lost with the window. What is being typed in the
// header goes with them.
func (u *ui) saveServer(change func(*models.ServerConfig)) {
	c, _ := u.config()
	change(&c)
	u.s.status.Config = c
	u.saves.add(func() { u.app.SaveServerConfig(c) })
}

func (d *tlsDialog) layout(gtx C, u *ui) {
	if !d.open {
		return
	}
	t := u.tr.T
	if d.tab.Update(gtx) {
		d.said, d.failed = "", ""
	}
	d.f.begin()
	parts := []layout.Widget{
		u.th.Tabs(&d.tab, []kit.Tab{{Label: t("tls.pkiAssistant")}, {Label: t("tls.manual")}}).Layout,
		orNil(d.failed != "", u.note(kit.StateBad, d.failed)),
		orNil(d.said != "", u.note(kit.StateGood, d.said)),
	}
	if d.tab.Selected == 0 {
		parts = append(parts, d.assistant(u)...)
	} else {
		parts = append(parts, d.manual(u)...)
	}
	closed := d.close.Clicked(gtx)
	if u.modal(gtx, &d.dlg, t("tls.title"), 720, &d.lists[d.tab.Selected], parts,
		atRight(u.th.Button(&d.close, kit.Secondary, t("tls.close")).Layout)) || closed {
		d.open = false
	}
}

func (d *tlsDialog) step(u *ui, n, name, about string, done bool) layout.Widget {
	col := u.th.C.Accent
	if done {
		col = u.th.C.Good
	}
	return column(6, line(8, u.chip(n, col), u.heading(name)), u.hint(about))
}

func (d *tlsDialog) assistant(u *ui) []layout.Widget {
	t := u.tr.T
	parts := []layout.Widget{d.step(u, "1", t("tls.caTitle"), t("tls.caDesc"), d.ca != nil)}
	if d.ca == nil {
		parts = append(parts, d.options(u, "ca", &d.caOpts, "Syslog CA")...)
		parts = append(parts, d.f.big(u, "ca.make", kit.Primary, t(either(d.busy, "tls.generatingCA", "tls.generateCA")), d.busy || !d.f.reads(), func() { d.makeCA(u) }))
	} else {
		parts = append(parts, d.certificate(u, d.ca, false, line(8,
			d.f.small(u, "ca.export", kit.Secondary, t("tls.exportCACert"), d.busy, func() {
				d.run(u, func() (string, func(), error) {
					path, err := u.app.ExportCACertificate()
					if path == "" { // Cancelled.
						return "", nil, err
					}
					return t("tls.caExported", "path", path), nil, err
				})
			}),
			d.f.small(u, "ca.again", kit.Tertiary, t("tls.regenerate"), d.busy, func() { d.ca, d.cert = nil, nil }))))
	}

	parts = append(parts, layout.Spacer{Height: 6}.Layout,
		d.step(u, "2", t("tls.serverCertTitle"), t("tls.serverCertDesc"), d.cert != nil))
	switch {
	case d.ca == nil:
		parts = append(parts, u.empty(t("tls.generateCAFirst")))
	case d.cert != nil:
		parts = append(parts, d.certificate(u, d.cert, true, line(8,
			d.f.small(u, "cert.export", kit.Secondary, t("tls.exportServerCertKey"), d.busy, func() {
				d.run(u, func() (string, func(), error) {
					said, err := u.app.ExportServerCertificate()
					return said, nil, err
				})
			}),
			d.f.small(u, "cert.again", kit.Tertiary, t("tls.regenerate"), d.busy, func() { d.cert = nil }))),
			u.note(kit.StateGood, t("tls.tlsReady")+"\n"+t("tls.tlsReadySub")))
	default:
		o := &d.certOpts
		parts = append(parts, d.options(u, "cert", o, d.fallbackName())...)
		parts = append(parts,
			u.labelled(t("tls.dnsNames"), d.f.list(u, "cert.dns", &o.DNSNames, "localhost")),
			u.labelled(t("tls.ipAddresses"), d.f.list(u, "cert.ips", &o.IPAddresses, "192.168.x.x")))
		if len(d.ips) > 0 {
			chips := []layout.Widget{u.th.Label(12, u.th.C.Muted, t("tls.detectedIPs")).Layout}
			for _, ip := range d.ips {
				chips = append(chips, d.f.small(u, "ip."+ip, kit.Tertiary, ip, slices.Contains(o.IPAddresses, ip), func() {
					o.IPAddresses = append(o.IPAddresses, ip)
				}))
			}
			parts = append(parts, u.labelled("", func(gtx C) D { return kit.Flow(gtx, 6, chips...) }))
		}
		parts = append(parts, u.note(kit.StateWarn, t("tls.sanWarning")),
			d.f.big(u, "cert.make", kit.Primary, t(either(d.busy, "tls.generatingServerCert", "tls.generateServerCert")), d.busy || !d.f.reads(), func() { d.makeCert(u) }))
	}
	return parts
}

func either(is bool, yes, no string) string {
	if is {
		return yes
	}
	return no
}

// fallbackName is the server's name when none is written: the address devices
// most likely reach it at.
func (d *tlsDialog) fallbackName() string {
	if len(d.ips) > 0 {
		return d.ips[0]
	}
	return "localhost"
}

func (d *tlsDialog) options(u *ui, name string, o *models.CertOptions, hint string) []layout.Widget {
	t := u.tr.T
	return []layout.Widget{
		u.labelled(t("tls.algorithm"), pick(&d.f, u, name+".algorithm", &o.Algorithm,
			[]string{"RSA-2048", "RSA-4096", "ECDSA-P256", "ECDSA-P384"},
			[]string{"RSA 2048", "RSA 4096", "ECDSA P-256", "ECDSA P-384"}, 200)),
		u.labelled(t("tls.commonName"), d.f.text(u, name+".name", &o.CommonName, hint)),
		u.labelled(t("tls.validityDays"), fixed(100, d.f.figure(u, name+".days", &o.ValidityDays, 1, 7300))),
	}
}

func (d *tlsDialog) makeCA(u *ui) {
	o, said := d.caOpts, u.tr.T("tls.caGenerated")
	d.run(u, func() (string, func(), error) {
		info, err := u.app.GenerateCA(o)
		return said, func() { d.ca, d.cert = &info, nil }, err
	})
}

func (d *tlsDialog) makeCert(u *ui) {
	o, said := d.certOpts, u.tr.T("tls.serverCertGenerated")
	o.CommonName = cmp.Or(strings.TrimSpace(o.CommonName), d.fallbackName())
	d.run(u, func() (string, func(), error) {
		info, err := u.app.GenerateServerCert(o)
		return said, func() {
			d.cert = &info
			u.saveServer(func(c *models.ServerConfig) { c.UseSelfSigned = true })
		}, err
	})
}

// certificate is CertInfoCard.svelte.
func (d *tlsDialog) certificate(u *ui, info *models.CertInfo, server bool, actions layout.Widget) layout.Widget {
	t := u.tr.T
	row := func(key, value string) layout.Widget {
		return orNil(value != "", u.labelled(t(key), u.th.Code(12, u.th.C.Text, u.masked(value)).Wrapped(4).Layout))
	}
	rows := []layout.Widget{row("tls.subject", info.Subject)}
	if server {
		rows = append(rows, row("tls.issuer", info.Issuer))
	}
	rows = append(rows, row("tls.validUntil", info.NotAfter), row("tls.algorithm", info.Algorithm+" ("+info.KeySize+")"))
	if server {
		rows = append(rows, row("tls.dnsSANs", strings.Join(info.DNSNames, ", ")), row("tls.ipSANs", strings.Join(info.IPAddresses, ", ")))
	}
	return u.card(column(6, append(rows, row("tls.sha256", info.SHA256Fingerprint), actions)...))
}

// manual is TLSManual.svelte: a certificate and its key, in files.
func (d *tlsDialog) manual(u *ui) []layout.Widget {
	t := u.tr.T
	file := func(name, label, hint, path string, choose func() (string, error), put func(*models.ServerConfig, string)) layout.Widget {
		return u.labelled(t(label), beside(8, d.f.text(u, name, &path, t(hint), off(true)),
			d.f.small(u, name+".browse", kit.Secondary, t("tls.browse"), d.busy, func() {
				d.run(u, func() (string, func(), error) {
					p, err := choose()
					return "", func() {
						if p == "" {
							return // Cancelled.
						}
						u.saveServer(func(c *models.ServerConfig) {
							put(c, p)
							c.UseSelfSigned = false
						})
					}, err
				})
			})))
	}
	c := u.s.status.Config
	return []layout.Widget{
		u.heading(t("tls.loadExistingCert")),
		u.hint(t("tls.loadExistingCertDesc")),
		file("certificate", "tls.certificate", "tls.selectPemCrt", c.CertFile, u.app.SelectCertFile,
			func(c *models.ServerConfig, p string) { c.CertFile = p }),
		file("key", "tls.privateKey", "tls.selectPemKey", c.KeyFile, u.app.SelectKeyFile,
			func(c *models.ServerConfig, p string) { c.KeyFile = p }),
	}
}
