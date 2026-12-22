package native

import (
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"SyslogStudio/internal/app"
	"SyslogStudio/internal/importer"
	"SyslogStudio/internal/models"
	"SyslogStudio/internal/native/kit"
	"SyslogStudio/internal/notify"
	"SyslogStudio/internal/sources"
	"SyslogStudio/internal/storage"
)

// source is what the window asks of the application. *app.App is one; a test
// gives its own.
//
// Any of these may cross to the system service and wait for it, so none is
// called while a frame is drawn: a goroutine asks, and posts the answer.
type source interface {
	GetDataDirConflict() string
	IsEncryptionLocked() bool
	GetServerStatus() models.ServerStatus
	GetStats() models.ServerStats
	GetStorageStats() models.StorageStats
	IsStorageReady() bool
	GetNetworkInterfaces() []models.NetworkInterface
	StartServer(models.ServerConfig) error
	StopServer() error
	SavePreference(key, value string) error
	QuitApplication()
	HideToBackground()
	CancelClose()
	GetInterface() app.InterfaceChoice
	SetInterface(window string) error
	SetInterfaceWelcomed() error
	RestartInterface() error
	IsTrayAvailable() bool
	SetTrayLabels(show, quit string)

	GetAlertRules() []models.AlertRule
	AddAlertRule(models.AlertRule) models.AlertRule
	UpdateAlertRule(models.AlertRule) bool
	DeleteAlertRule(id string) bool
	GetAlertHistory() []models.AlertEvent
	ClearAlertHistory()

	GetNotifyRoutes() []notify.Route
	GetNotifySinks() []notify.SinkConfig
	SaveNotifyRoute(notify.Route) error
	DeleteNotifyRoute(id string)
	SaveNotifySink(notify.SinkConfig) error
	DeleteNotifySink(id string)
	TestNotifySink(notify.SinkConfig) error
	GetNotifyLog() []notify.DeliveryEntry
	ClearNotifyLog()
	GetNotifyStats() notify.Stats
	AreSinkCredentialsUnencrypted() bool
	SelectCertFile() (string, error)
	SelectKeyFile() (string, error)

	StartSimulator(models.SimulatorConfig) error
	StopSimulator() error
	GetSimulatorStatus() models.SimulatorStatus
	GetSimulatorConfig() models.SimulatorConfig
	SaveSimulatorConfig(models.SimulatorConfig)
	GetScenarioDurationSeconds() int

	GetStorageConfig() models.StorageConfig
	SetStorageConfig(models.StorageConfig)
	CompactDatabase() error
	ClearDatabase() error
	GetCloseAction() string
	SetCloseAction(string)
	GetUpdateConfig() models.UpdateConfig
	SetUpdateConfig(models.UpdateConfig)
	CheckForUpdate() (models.UpdateInfo, error)
	OpenURL(url string)

	SaveServerConfig(models.ServerConfig)
	GetLocalIPs() []string
	GetCACertInfo() (models.CertInfo, error)
	GetServerCertInfo() (models.CertInfo, error)
	GenerateCA(models.CertOptions) (models.CertInfo, error)
	GenerateServerCert(models.CertOptions) (models.CertInfo, error)
	ExportCACertificate() (string, error)
	ExportServerCertificate() (string, error)
	IsCAKeyUnencrypted() bool

	IsEncryptionEnabled() bool
	EnableEncryption(password string) error
	DisableEncryption(password string) error
	ChangeEncryptionPassword(old, fresh string) error
	SealServiceHistory(password string) error
	GetOwnDatabase() models.OwnDatabase
	GetServiceLink() models.ServiceLink
	GetRecoveryKey() models.RecoveryKeyInfo
	CreateRecoveryKey() (models.RecoveryKeyInfo, error)
	RemoveRecoveryKey() error

	IsDatabaseLeftClear() bool
	GetUnlockLockoutSeconds() int
	UnlockDatabase(password string) error
	SelectRecoveryKeyFile() (string, error)
	UnlockWithRecoveryKeyFile(path string) error
	ResetEncryptionPassword(password string) error
	GetAutoStartError() string

	GetBackupConfig() models.BackupConfig
	SetBackupConfig(models.BackupConfig) error
	GetBackupStatus() models.BackupStatus
	GetBackupView() models.BackupView
	ListBackups() models.BackupListing
	BackupNow() error
	SelectBackupDir() (string, error)
	SelectBackupFile() (string, error)
	SelectSSHKeyFile() (string, error)
	DescribeBackup(path string) (models.BackupFile, error)
	OpenBackup(ref models.BackupRef, password, keyPath string) (models.BackupView, error)
	CloseBackup()
	ImportBackup(ref models.BackupRef, password, keyPath string) (models.HistoryCopy, error)
	ImportOpenBackup() (models.HistoryCopy, error)
	RestoreBackupFile(ref models.BackupRef, password, keyPath string) error
	SaveBackupDestinationForm(d models.BackupDestination, keyPath string) (models.BackupDestination, error)
	TestBackupDestinationForm(d models.BackupDestination, keyPath string) models.BackupDestinationCheck
	DeleteBackupDestination(id string) error

	GetBackgroundSettings() models.BackgroundSettings
	SetLaunchAtLogin(bool) error
	SetAutoStartListeners(bool)
	GetListenOnStart() bool
	SetListenOnStart(bool)
	GetSystemService() models.SystemServiceInfo
	InstallSystemService(sealed, bringHistory bool) error
	UninstallSystemService(purge, bringBack bool, password string) error
	StartSystemService() error
	StopSystemService() error
	AllowServiceAccess() error
	GetHistoryCopy() models.HistoryCopy

	SelectLogFile() (string, error)
	GetImportFormat() models.ImportFormat
	PreviewLogFile(path string, format models.ImportFormat) (importer.Preview, error)
	ImportLogFile(path string, persist bool, format models.ImportFormat) (importer.Result, error)

	DownloadAndApplyUpdate() error
	SkipUpdateVersion(version string)

	GetSourceRules() []models.SourceRule
	SaveSourceRule(models.SourceRule) (models.SourceRule, error)
	DeleteSourceRule(id string)
	ReorderSourceRules(ids []string) error
	TrySourceRule(models.SourceRule, []models.SourceSample) ([]models.SourceTrial, error)
	GetSourceTemplates() []models.SourceTemplate
	SaveSourceTemplate(models.SourceTemplate) (models.SourceTemplate, error)
	DeleteSourceTemplate(id string)
	ExportSourceRules([]models.SourceRule) (string, error)
	ReadSourceRulesFile() (sources.RuleFile, error)
	GetSourceDevices() []models.SourceDevice
	ClearSourceDevices()
	RereadHistory(models.RereadOptions) error
	GetHistoryReread() models.HistoryReread
	CancelHistoryReread()

	GetMessages(models.FilterCriteria) []models.SyslogMessage
	ClearMessages()
	QueryMessages(models.QueryOptions) models.PagedResult
	QueryMessageGroups(filter models.FilterCriteria, field string) []models.GroupSummary
	LookupAddress(address string) models.AddressInfo
	ExportLogs(filter models.FilterCriteria, format, timezone string) (string, error)
	ExportMessages(messages []models.SyslogMessage, format, timezone string) (string, error)
}

// state is what the window shows, all of it owned by the goroutine that draws:
// nothing else reads or writes it, which is why it has no lock.
type state struct {
	// loaded is false until the application has answered once.
	loaded bool
	// conflict says why this window cannot use its data directory, and
	// locked that the database waits for its password.
	conflict string
	locked   bool

	status     models.ServerStatus
	stats      models.ServerStats
	interfaces []models.NetworkInterface

	storage      models.StorageStats
	storageReady bool

	// link is which engine the window drives, and service the system
	// service's state, nil until it was asked.
	link    models.ServiceLink
	service *models.SystemServiceInfo
	// backup is the backup under way or the last, view the one the history
	// shows instead of the database, opened how far one is being opened, and
	// copy how far a history copied into another has got.
	backup models.BackupStatus
	view   models.BackupView
	opened float64
	copy   models.HistoryCopy
}

// mailbox carries work to the goroutine that draws.
type mailbox struct {
	mu   sync.Mutex
	work []func()
	// wake asks for a frame, which is what runs the work.
	wake func()
}

func (m *mailbox) post(f func()) {
	m.mu.Lock()
	m.work = append(m.work, f)
	m.mu.Unlock()
	m.wake()
}

func (m *mailbox) take() []func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	work := m.work
	m.work = nil
	return work
}

// reload asks the application for everything the window shows. It is what the
// webview's page does when it loads, and when the window starts or stops
// driving the system service; then, fresh, nothing received before counts.
func (u *ui) reload(fresh bool) {
	conflict := u.app.GetDataDirConflict()
	locked := conflict == "" && u.app.IsEncryptionLocked()
	status := u.app.GetServerStatus()
	stats := u.app.GetStats()
	interfaces := u.app.GetNetworkInterfaces()
	var held []models.SyslogMessage
	if conflict == "" && !locked {
		held = u.app.GetMessages(models.FilterCriteria{})
	}
	u.box.post(func() {
		u.logs.restart(held, fresh)
		u.s.loaded, u.s.conflict, u.s.locked = true, conflict, locked
		if locked {
			u.unlock.enter(u)
		}
		u.s.stats, u.s.interfaces = stats, interfaces
		u.setStatus(status)
		u.simulator.loaded = false
		u.settings.enter(u)
		u.open(u.page) // What the page shows is another engine's too.
	})
	u.refreshStorage()
	// Known even behind a lock: the service needs no password of ours.
	u.refreshService()
	if conflict != "" || locked {
		return
	}
	backup, view, copy := u.app.GetBackupStatus(), u.app.GetBackupView(), u.app.GetHistoryCopy()
	u.box.post(func() {
		u.s.backup, u.s.view, u.s.copy = backup, view, copy
		if !u.updates.asked {
			u.updates.asked = true
			go u.checkOnStart()
		}
	})
	u.warn()
	u.introduce()
}

// warn says what went wrong, or is wrong, before there was a window to say it.
func (u *ui) warn() {
	if u.app.IsCAKeyUnencrypted() {
		u.box.post(func() { u.say(u.tr.T("warnings.caKeyUnencrypted"), kit.StateWarn) })
	}
	if why := u.app.GetAutoStartError(); why != "" {
		u.box.post(func() { u.say(u.tr.T("background.autoStartFailed", "error", why), kit.StateBad) })
	}
}

func (u *ui) refreshStorage() {
	ready := u.app.IsStorageReady()
	var stats models.StorageStats
	if ready {
		stats = u.app.GetStorageStats()
	}
	u.box.post(func() { u.s.storage, u.s.storageReady = stats, ready })
}

// storageEvery is how often the database's size is read while the window is
// open: nothing announces a message being written.
const storageEvery = 5 * time.Second

// serviceEvery is often enough for a banner, and rare enough to cost nothing.
const serviceEvery = 30 * time.Second

func (u *ui) watchStorage(done <-chan struct{}) {
	t := time.NewTicker(storageEvery)
	defer t.Stop()
	// The service is another process: nothing announces that it stopped.
	service := time.NewTicker(serviceEvery)
	defer service.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			u.refreshStorage()
		case <-service.C:
			u.refreshService()
		}
	}
}

// onEvent takes what the application says happened, from any goroutine.
func (u *ui) onEvent(name string, data ...interface{}) {
	switch name {
	case "syslog:status":
		if s, ok := eventData[models.ServerStatus](name, data); ok {
			u.box.post(func() { u.setStatus(s) })
		}
	case "syslog:stats":
		if s, ok := eventData[models.ServerStats](name, data); ok {
			u.box.post(func() { u.s.stats = s })
		}
	case "syslog:storageReady":
		go u.refreshStorage()
	case "backend:changed":
		go u.reload(true)
	case "syslog:messages":
		if batch, ok := eventData[[]models.SyslogMessage](name, data); ok {
			u.box.post(func() { u.logs.receive(batch) })
		}
	case "syslog:delivery":
		if e, ok := eventData[notify.DeliveryEntry](name, data); ok {
			u.box.post(func() { u.routing.delivered(u, e) })
		}
	case "syslog:simulatorStatus":
		if s, ok := eventData[models.SimulatorStatus](name, data); ok {
			u.box.post(func() { u.simulator.status = s })
		}
	case "history:reread":
		if r, ok := eventData[models.HistoryReread](name, data); ok {
			u.box.post(func() { u.settings.sources.rereading(u, r) })
		}
	case "syslog:alerts":
		if events, ok := eventData[[]models.AlertEvent](name, data); ok {
			u.bell.ring(events)
			u.box.post(func() { u.alerts.raised(events) })
		}
	case "syslog:cryptoProgress":
		if p, ok := eventData[storage.CryptoProgress](name, data); ok {
			u.box.post(func() { u.unlock.progress = p })
		}
	case "app:closeRequested":
		u.box.post(u.askClose)
	case "service:link":
		go u.refreshService()
	case "backup:status":
		if s, ok := eventData[models.BackupStatus](name, data); ok {
			u.box.post(func() { u.backingUp(s) })
		}
	case "backup:openProgress":
		if p, ok := eventData[float64](name, data); ok {
			u.box.post(func() { u.s.opened = p })
		}
	case "history:copy":
		if c, ok := eventData[models.HistoryCopy](name, data); ok {
			u.box.post(func() { u.copying(c) })
		}
	case "update:progress":
		if p, ok := eventData[int](name, data); ok {
			u.box.post(func() { u.updates.progress = p })
		}
	case "syslog:queryProgress":
		if p, ok := eventData[map[string]any](name, data); ok {
			u.box.post(func() { u.logs.progress(p) })
		}
	case "inbox:collected":
		// The service's messages reached the history.
		u.box.post(func() {
			if u.logs.historyShown() {
				u.logs.query(max(1, u.logs.hist.page))
			}
		})
	}
}

// eventData is an event's first value: as it is from the window's own engine,
// and as JSON from the system service.
func eventData[T any](name string, data []interface{}) (T, bool) {
	var v T
	if len(data) == 0 {
		return v, false
	}
	switch d := data[0].(type) {
	case T:
		return d, true
	case *T:
		if d == nil {
			return v, false
		}
		return *d, true
	case json.RawMessage:
		if err := json.Unmarshal(d, &v); err != nil {
			slog.Warn("an event could not be read", "event", name, "error", err)
			return v, false
		}
		return v, true
	}
	slog.Warn("an event carries something else than expected", "event", name)
	return v, false
}
