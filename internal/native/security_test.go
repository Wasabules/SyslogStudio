package native

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"SyslogStudio/internal/models"
	"SyslogStudio/internal/storage"

	"gioui.org/io/key"
)

// secrets is what a fakeApp knows of certificates and passwords.
type secrets struct {
	ca, cert  *models.CertInfo
	saved     []models.ServerConfig
	password  string
	encrypted bool
	link      models.ServiceLink
	own       models.OwnDatabase
	key       models.RecoveryKeyInfo
	attempts  int
	lockout   int
	leftClear bool
	reset     string
	sealed    string
}

func (a *fakeApp) SaveServerConfig(c models.ServerConfig) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.saved = append(a.sec.saved, c)
	a.status.Config = c
}
func (a *fakeApp) GetLocalIPs() []string { return []string{"192.0.2.10", "192.0.2.11"} }
func certOr(c *models.CertInfo) (models.CertInfo, error) {
	if c == nil {
		return models.CertInfo{}, errors.New("none")
	}
	return *c, nil
}
func (a *fakeApp) GetCACertInfo() (models.CertInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return certOr(a.sec.ca)
}
func (a *fakeApp) GetServerCertInfo() (models.CertInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return certOr(a.sec.cert)
}
func (a *fakeApp) GenerateCA(o models.CertOptions) (models.CertInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.ca = &models.CertInfo{Subject: "CN=" + o.CommonName, NotAfter: "2036-12-20", Algorithm: "RSA", KeySize: "2048 bits", SHA256Fingerprint: strings.Repeat("AB:", 31) + "AB"}
	return *a.sec.ca, nil
}
func (a *fakeApp) GenerateServerCert(o models.CertOptions) (models.CertInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.cert = &models.CertInfo{Subject: "CN=" + o.CommonName, Issuer: "CN=Syslog CA", NotAfter: "2036-12-20", Algorithm: "RSA", KeySize: "2048 bits",
		DNSNames: o.DNSNames, IPAddresses: o.IPAddresses, SHA256Fingerprint: strings.Repeat("CD:", 31) + "CD"}
	return *a.sec.cert, nil
}
func (a *fakeApp) ExportCACertificate() (string, error) { return "/media/ca-cert.pem", nil }
func (a *fakeApp) SelectKeyFile() (string, error)       { return "/etc/other-key.pem", nil }
func (a *fakeApp) IsCAKeyUnencrypted() bool             { return false }
func (a *fakeApp) GetAutoStartError() string            { return "" }
func (a *fakeApp) IsEncryptionEnabled() bool {
	return locked(a, func() bool { return a.sec.encrypted })
}
func (a *fakeApp) EnableEncryption(p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.password, a.sec.encrypted = p, true
	return nil
}
func (a *fakeApp) DisableEncryption(p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p != a.sec.password {
		return errors.New("message authentication failed")
	}
	a.sec.encrypted = false
	return nil
}
func (a *fakeApp) ChangeEncryptionPassword(old, fresh string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.password = fresh
	return nil
}
func (a *fakeApp) SealServiceHistory(p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.sealed, a.sec.link.Sealed = p, true
	return nil
}
func (a *fakeApp) GetOwnDatabase() models.OwnDatabase { return a.sec.own }
func (a *fakeApp) GetServiceLink() models.ServiceLink {
	return locked(a, func() models.ServiceLink { return a.sec.link })
}
func (a *fakeApp) GetRecoveryKey() models.RecoveryKeyInfo { return a.sec.key }
func (a *fakeApp) CreateRecoveryKey() (models.RecoveryKeyInfo, error) {
	return models.RecoveryKeyInfo{Set: true, ID: "7F3A", Created: "2026-12-22T09:00:00Z"}, nil
}
func (a *fakeApp) RemoveRecoveryKey() error  { return nil }
func (a *fakeApp) IsDatabaseLeftClear() bool { return a.sec.leftClear }
func (a *fakeApp) GetUnlockLockoutSeconds() int {
	return locked(a, func() int { return a.sec.lockout })
}
func (a *fakeApp) UnlockDatabase(p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sec.attempts++; p != a.sec.password {
		if a.sec.attempts > 1 {
			a.sec.lockout = 30
		}
		return errors.New("incorrect password")
	}
	a.locked = false
	return nil
}
func (a *fakeApp) SelectRecoveryKeyFile() (string, error) { return "/media/usb/recovery.key", nil }
func (a *fakeApp) UnlockWithRecoveryKeyFile(string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.locked = false
	return nil
}
func (a *fakeApp) ResetEncryptionPassword(p string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sec.reset = p
	return nil
}

func TestTheCertificatesAreMadeStepByStep(t *testing.T) {
	a := newFakeApp()
	w := open(t, a, "en", nil)
	if w.shows("TLS Config") {
		t.Error("the certificates are offered while TLS is off")
	}
	w.u.server.tls.on.Value = true
	w.u.server.tls.port.SetText("7514")
	w.frame()
	w.u.server.certs.Click()
	w.frame()
	d := &w.u.tls
	w.until("the assistant", func() bool { return len(d.ips) == 2 && w.shows("Generate a CA certificate first") })
	w.shot("tls-ca")
	w.click("Generate CA")
	w.until("the authority", func() bool { return d.ca != nil && w.shows("CN=Syslog CA") })
	w.typed(&d.f, "cert.dns", "logs.example.com, localhost")
	d.lists[0].ScrollTo(100)
	w.frame()
	w.frame()
	w.click("Generate Server Certificate")
	w.until("the certificate", func() bool { return d.cert != nil })
	if d.cert.Subject != "CN=192.0.2.10" || !slices.Equal(d.cert.IPAddresses, []string{"192.0.2.10", "192.0.2.11"}) || d.cert.DNSNames[0] != "logs.example.com" {
		t.Errorf("made %+v", d.cert)
	}
	w.until("it is the server's", func() bool {
		s := locked(a, func() []models.ServerConfig { return slices.Clone(a.sec.saved) })
		return len(s) == 1 && s[0].UseSelfSigned && s[0].TLSPort == 7514 && s[0].TLSEnabled
	})
	w.frame()
	w.shot("tls-ready")

	d.lists[0].ScrollTo(0)
	w.frame()
	w.click("Manual")
	w.shot("tls-manual")
	w.click("Private Key:") // Nothing to press there: the button is Browse.
}

func TestAKeyChosenIsKeptAtOnce(t *testing.T) {
	a := newFakeApp()
	a.status.Config.UseSelfSigned = true
	w := open(t, a, "en", nil)
	w.u.tls.show(w.u)
	w.frame()
	w.click("Manual")
	w.clickLast("Browse")
	w.until("the key is kept", func() bool {
		c := a.GetServerStatus().Config
		return c.KeyFile == "/etc/other-key.pem" && c.CertFile == "/etc/cert.pem" && !c.UseSelfSigned
	})
	w.until("and shown", func() bool { return w.u.tls.f.fields["key"].ed.Text() == "/etc/other-key.pem" })
}

func TestEncryptingAsksTwiceAndWarns(t *testing.T) {
	a := newFakeApp()
	w := settings(t, a, nil, "Storage")
	p := &w.u.settings.storage.encryption
	down := func() {
		w.frame()
		w.u.settings.lists[tabStorage].ScrollTo(100)
		w.frame()
		w.frame()
	}
	down()
	w.click("Encrypt database at rest")
	down()
	w.typed(&p.f, "password", "one")
	w.typed(&p.f, "again", "two")
	w.click("Enable Encryption")
	if p.err != "Passwords do not match." || w.u.question.do != nil {
		t.Fatalf("two passwords: %q", p.err)
	}
	w.typed(&p.f, "again", "one")
	down()
	w.click("Enable Encryption")
	w.shot("encryption-warning")
	if a.IsEncryptionEnabled() {
		t.Fatal("encrypted before the warning was answered")
	}
	w.click("I understand, enable encryption")
	w.until("encrypted", func() bool { return a.sec.password == "one" && p.on && !p.busy })
	if p.password != "" || p.again != "" {
		t.Error("the password is kept in the form")
	}

	w.click("Encrypt database at rest")
	down()
	w.typed(&p.f, "password", "wrong")
	w.click("Disable Encryption")
	w.until("why not", func() bool { return p.err == "Incorrect password. Please try again." && !p.busy })
	w.click("Encrypt database at rest")
	down()
	w.click("Change the password")
	down()
	w.typed(&p.f, "password", "one")
	w.typed(&p.f, "fresh", "three")
	w.typed(&p.f, "freshAgain", "three")
	w.shot("encryption-change")
	w.clickLast("Change the password")
	w.until("changed", func() bool {
		return locked(a, func() string { return a.sec.password }) == "three" && !p.changing && !p.busy
	})
	down()
	w.click("Create a recovery key…")
	w.until("the key", func() bool { return p.key.Set && w.shows("Key 7F3A") })
}

func TestAServiceInTheClearIsSealed(t *testing.T) {
	a := newFakeApp()
	a.sec.link, a.sec.own = models.ServiceLink{Mode: "service"}, models.OwnDatabase{Encrypted: true}
	w := settings(t, a, nil, "Storage")
	p := &w.u.settings.storage.encryption
	w.until("it is said", func() bool { return p.clear })
	w.u.settings.lists[tabStorage].ScrollTo(100)
	w.frame()
	w.frame()
	w.typed(&p.f, "password", "one")
	w.click("Encrypt and seal the service")
	w.until("sealed, without a warning", func() bool { return !p.clear && locked(a, func() string { return a.sec.sealed }) == "one" })
}

func TestTheDatabaseIsUnlocked(t *testing.T) {
	a := newFakeApp()
	a.locked, a.sec.password, a.sec.leftClear = true, "right", true
	a.held = messages(0, 3)
	w := open(t, a, "en", nil)
	s := &w.u.unlock
	w.until("the field has the focus", func() bool { return s.leftClear && s.aimed && w.gtx().Focused(&s.f.fields["password"].ed) })
	w.shot("unlock")
	w.typed(&s.f, "password", "wrong")
	w.r.Queue(key.Event{Name: key.NameReturn, State: key.Press})
	w.until("why not", func() bool { return w.shows("incorrect password") && s.password == "" })
	w.u.onEvent("syslog:cryptoProgress", storage.CryptoProgress{Phase: "decrypting", Percent: 40, SizeMB: 12})
	w.frame()
	if s.progress.Percent != 40 {
		t.Error("the progress is not followed")
	}
	w.typed(&s.f, "password", "wrong")
	w.click("Unlock")
	w.until("it waits", func() bool { return w.shows("Locked for 30s") })
	w.typed(&s.f, "password", "right")
	w.click("Unlock")
	if s.busy {
		t.Error("tried while locked out")
	}
	s.lockOut(0)
	w.frame()
	w.typed(&s.f, "password", "right")
	w.click("Unlock")
	w.until("the application", func() bool { return !w.u.s.locked && w.shows("Start") })
	w.until("the password is forgotten", func() bool { return s.password == "" && s.f.fields == nil })
	w.rows(3)
}

func TestTheRecoveryKeyUnlocksAndAsksForAPassword(t *testing.T) {
	a := newFakeApp()
	a.locked, a.sec.key = true, models.RecoveryKeyInfo{Set: true}
	w := open(t, a, "en", nil)
	s := &w.u.unlock
	w.until("the key is offered", func() bool { return w.shows("Use the recovery key") })
	w.click("Forgot the password? Use the recovery key")
	w.click("Choose the key file…")
	w.until("the file", func() bool { return w.shows("Key file: recovery.key") })
	w.click("Unlock with the key")
	w.until("a new password is asked for", func() bool { return s.mode == newPassword && s.aimed })
	w.shot("unlock-reset")
	w.typed(&s.f, "fresh", "new")
	w.typed(&s.f, "again", "ne")
	w.click("Set the password")
	if !w.shows("Passwords do not match.") {
		t.Error("two passwords are taken")
	}
	w.typed(&s.f, "again", "new")
	w.click("Set the password")
	w.until("the application", func() bool { return !w.u.s.locked && a.sec.reset == "new" })
}
