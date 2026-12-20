package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	graphqlapi "github.com/webappsgo/usenexus/src/graphql"
	"github.com/webappsgo/usenexus/src/server/service"
)

type appConfig = config.Config

type configReloadResult struct {
	Status         string   `json:"status"`
	Applied        []string `json:"applied"`
	PendingRestart bool     `json:"pending_restart"`
	RestartReason  []string `json:"restart_reason,omitempty"`
}

func (a *App) configSnapshot() config.Config {
	a.configMu.RLock()
	defer a.configMu.RUnlock()
	return cloneConfigValue(reflect.ValueOf(a.Config)).Interface().(config.Config)
}

func (a *App) updateConfig(update func(*appConfig)) {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	next := cloneConfigValue(reflect.ValueOf(a.Config)).Interface().(config.Config)
	update(&next)
	a.Config = cloneConfigValue(reflect.ValueOf(next)).Interface().(config.Config)
}

// UpdateConfig applies a synchronized configuration mutation.
func (a *App) UpdateConfig(update func(*config.Config)) {
	a.updateConfig(update)
}

func cloneConfigValue(value reflect.Value) reflect.Value {
	if !value.IsValid() {
		return value
	}
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type()).Elem()
		copy.Set(cloneConfigValue(value.Elem()))
		return copy
	case reflect.Pointer:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type().Elem())
		copy.Elem().Set(cloneConfigValue(value.Elem()))
		return copy
	case reflect.Map:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			copy.SetMapIndex(cloneConfigValue(iter.Key()), cloneConfigValue(iter.Value()))
		}
		return copy
	case reflect.Slice:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for i := 0; i < value.Len(); i++ {
			copy.Index(i).Set(cloneConfigValue(value.Index(i)))
		}
		return copy
	case reflect.Array:
		copy := reflect.New(value.Type()).Elem()
		for i := 0; i < value.Len(); i++ {
			copy.Index(i).Set(cloneConfigValue(value.Index(i)))
		}
		return copy
	case reflect.Struct:
		copy := reflect.New(value.Type()).Elem()
		copy.Set(value)
		for i := 0; i < value.NumField(); i++ {
			if copy.Field(i).CanSet() && value.Field(i).CanInterface() {
				copy.Field(i).Set(cloneConfigValue(value.Field(i)))
			}
		}
		return copy
	default:
		return value
	}
}

func (a *App) operatorTokenValue() string {
	a.operatorTokenMu.RLock()
	defer a.operatorTokenMu.RUnlock()
	return a.operatorToken
}

func (a *App) setOperatorToken(value string) {
	a.operatorTokenMu.Lock()
	a.operatorToken = value
	a.operatorTokenMu.Unlock()
}

func (a *App) emailSenderSnapshot() interface {
	Configured() bool
	Test(context.Context) error
	Send(context.Context, service.EmailMessage) error
} {
	a.emailSenderMu.RLock()
	defer a.emailSenderMu.RUnlock()
	return a.EmailSender
}

func (a *App) setEmailSender(sender interface {
	Configured() bool
	Test(context.Context) error
	Send(context.Context, service.EmailMessage) error
}) {
	a.emailSenderMu.Lock()
	a.EmailSender = sender
	a.emailSenderMu.Unlock()
}

func (a *App) emailConfigured() bool {
	sender := a.emailSenderSnapshot()
	return sender != nil && sender.Configured()
}

func (a *App) sendEmail(ctx context.Context, message service.EmailMessage) error {
	sender := a.emailSenderSnapshot()
	if sender == nil || !sender.Configured() {
		return errors.New("outbound email is not configured")
	}
	return sender.Send(ctx, message)
}

func (a *App) replaceConfig(next config.Config) {
	a.configMu.Lock()
	a.Config = cloneConfigValue(reflect.ValueOf(next)).Interface().(config.Config)
	a.configMu.Unlock()
}

func (a *App) routerSnapshot() chi.Router {
	a.routerMu.RLock()
	defer a.routerMu.RUnlock()
	return a.router
}

func (a *App) rebuildRoutes() {
	next := a.routes()
	a.routerMu.Lock()
	a.router = next
	a.routerMu.Unlock()
}

func (a *App) rebuildGraphQLHandler(cfg config.Config) {
	document, err := a.openAPIDocument()
	var handler http.Handler
	if err == nil {
		handler, err = graphqlapi.NewHandlerWithOpenAPI(document, a.graphQLReadOperation)
	}
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("rebuild GraphQL schema", "error_type", fmt.Sprintf("%T", err))
		}
		handler = graphqlapi.NewUnavailableHandler(err)
	}
	a.graphQLMu.Lock()
	a.graphQLHandler = handler
	a.graphQLMu.Unlock()
}

func (a *App) notifySchedulerConfigChanged() {
	a.schedulerMu.RLock()
	changed := a.schedulerChanged
	a.schedulerMu.RUnlock()
	if changed != nil {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
}

func (a *App) pendingRestartState() (bool, []string) {
	a.restartStateMu.RLock()
	defer a.restartStateMu.RUnlock()
	return a.pendingRestart, append([]string(nil), a.restartSettings...)
}

// SetRestartSignal connects authenticated restart requests to the running server loop.
func (a *App) SetRestartSignal(signal chan<- struct{}) {
	a.restartStateMu.Lock()
	defer a.restartStateMu.Unlock()
	a.restartSignal = signal
}

// SetRestoreSignal connects verified restore requests to the runtime shutdown loop.
func (a *App) SetRestoreSignal(signal chan<- RestoreJob) {
	a.restartStateMu.Lock()
	defer a.restartStateMu.Unlock()
	a.restoreSignal = signal
}

// QueueRestore schedules one verified restore after the runtime drains its listeners.
func (a *App) QueueRestore(job RestoreJob) bool {
	if job == nil {
		return false
	}
	a.restoreSignalMu.Lock()
	defer a.restoreSignalMu.Unlock()
	if a.restoreQueued {
		return false
	}
	a.restartStateMu.RLock()
	signal := a.restoreSignal
	a.restartStateMu.RUnlock()
	if signal == nil {
		return false
	}
	select {
	case signal <- job:
		a.restoreQueued = true
		return true
	default:
		return false
	}
}

// SetStartedElevated records the privilege state captured before startup drops privileges.
func (a *App) SetStartedElevated(elevated bool) {
	a.startedElevated = elevated
}

func (a *App) RequestRestart() bool {
	a.restartStateMu.RLock()
	signal := a.restartSignal
	a.restartStateMu.RUnlock()
	if signal == nil {
		return false
	}
	select {
	case signal <- struct{}{}:
	default:
	}
	return true
}

func (a *App) setPendingRestart(settings []string) {
	a.restartStateMu.Lock()
	defer a.restartStateMu.Unlock()
	ordered := append([]string(nil), settings...)
	sort.Strings(ordered)
	a.restartSettings = compactStrings(ordered)
	a.pendingRestart = len(a.restartSettings) != 0
}

func (a *App) startConfigWatcher(parent context.Context, configPath string) {
	if parent == nil || strings.TrimSpace(configPath) == "" {
		return
	}
	a.configWatcherMu.Lock()
	if a.configWatcherCancel != nil && a.configWatcherPath == configPath {
		a.configWatcherMu.Unlock()
		return
	}
	if a.configWatcherCancel != nil {
		a.configWatcherCancel()
	}
	ctx, cancel := context.WithCancel(parent)
	a.configWatcherCancel = cancel
	a.configWatcherPath = configPath
	a.configWatcherMu.Unlock()
	go a.watchConfiguration(ctx, configPath)
}

func (a *App) stopConfigWatcher() {
	a.configWatcherMu.Lock()
	if a.configWatcherCancel != nil {
		a.configWatcherCancel()
		a.configWatcherCancel = nil
	}
	a.configWatcherPath = ""
	a.configWatcherContext = nil
	a.configWatcherMu.Unlock()
}

func (a *App) watchConfiguration(ctx context.Context, configPath string) {
	lastFingerprint := configDirectoryFingerprint(configPath)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fingerprint := configDirectoryFingerprint(configPath)
			if fingerprint == "" || fingerprint == lastFingerprint {
				continue
			}
			if _, err := a.reloadConfiguration(ctx, configPath); err != nil {
				if a.Logger != nil {
					a.Logger.Warn("configuration reload rejected", "error_type", fmt.Sprintf("%T", err))
				}
				continue
			}
			lastFingerprint = fingerprint
		}
	}
}

func (a *App) reloadConfiguration(ctx context.Context, configPath string) (configReloadResult, error) {
	if a == nil || strings.TrimSpace(configPath) == "" {
		return configReloadResult{}, errors.New("configuration path is unavailable")
	}
	a.configReloadMu.Lock()
	defer a.configReloadMu.Unlock()
	if err := ctx.Err(); err != nil {
		return configReloadResult{}, err
	}
	current := a.configSnapshot()
	candidate, err := config.Load(configPath)
	if err != nil {
		return configReloadResult{}, fmt.Errorf("load configuration: %w", err)
	}
	candidate.Server.DebugEnabled = current.Server.DebugEnabled
	changed := changedConfigSettings(current, candidate)
	if len(changed) == 0 {
		a.setPendingRestart(nil)
		pending, reasons := a.pendingRestartState()
		return configReloadResult{Status: configReloadStatus(pending), PendingRestart: pending, RestartReason: reasons}, nil
	}
	restart := make([]string, 0)
	for _, setting := range changed {
		if requiresConfigRestart(setting) {
			restart = append(restart, setting)
		}
	}
	if err := a.applyConfigManagers(ctx, current, candidate, changed); err != nil {
		return configReloadResult{}, err
	}
	preserveRestartRequiredSettings(&candidate, current)
	a.configGenerationMu.Lock()
	defer a.configGenerationMu.Unlock()
	if hasChangedPrefix(changed, "server.notifications.email") {
		a.configureEmailSender(ctx, &candidate)
	}
	if current.Server.OperatorToken != candidate.Server.OperatorToken {
		a.setOperatorToken(candidate.Server.OperatorToken)
	}
	a.replaceConfig(candidate)
	if hasChangedPrefix(changed, "server.ssl.letsencrypt") || hasChangedPrefix(changed, "server.features.custom_domains.ssl_renewal_days") {
		if len(a.installationSecret()) == 32 {
			a.installCustomDomainACMEManager(a.newCustomDomainACMEManager(candidate))
		}
	}
	a.setPendingRestart(restart)
	a.rebuildRoutes()
	if hasChangedPrefix(changed, "server.orgs.enabled") || hasChangedPrefix(changed, "users.enabled") {
		a.rebuildGraphQLHandler(candidate)
	}
	if hasChangedPrefix(changed, "scheduler") {
		a.notifySchedulerConfigChanged()
	}
	pending, reasons := a.pendingRestartState()
	applied := make([]string, 0, len(changed)-len(restart))
	for _, setting := range changed {
		if !requiresConfigRestart(setting) {
			applied = append(applied, setting)
		}
	}
	sort.Strings(applied)
	return configReloadResult{Status: configReloadStatus(pending), Applied: applied, PendingRestart: pending, RestartReason: reasons}, nil
}

func configDirectoryFingerprint(configPath string) string {
	var entries []string
	root := filepath.Dir(configPath)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && filepath.Base(path) != "server.d" {
				return filepath.SkipDir
			}
			return nil
		}
		if path != configPath && filepath.Base(path) != "secrets.yml" && filepath.Dir(path) != filepath.Join(root, "server.d") {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		entries = append(entries, fmt.Sprintf("%s:%d:%d", path, info.ModTime().UnixNano(), info.Size()))
		return nil
	})
	if err != nil {
		return ""
	}
	sort.Strings(entries)
	return strings.Join(entries, "\n")
}

func hasChangedPrefix(changed []string, prefix string) bool {
	for _, setting := range changed {
		if setting == prefix || strings.HasPrefix(setting, prefix+".") {
			return true
		}
	}
	return false
}

func (a *App) configureEmailSender(ctx context.Context, candidate *config.Config) {
	smtp := candidate.Server.Notifications.Email.SMTP
	if smtp.Host == "" {
		a.setEmailSender(nil)
		candidate.Users.RequireEmailVerification = false
		return
	}
	fqdn := strings.TrimSuffix(strings.TrimSpace(candidate.Server.FQDN), ".")
	if fqdn == "" {
		fqdn = "localhost"
	}
	from := candidate.Server.Notifications.Email.From
	if from.Name == "" {
		from.Name = "usenexus"
	}
	if from.Email == "" {
		from.Email = "no-reply@" + fqdn
	}
	sender := service.EmailSender{Config: service.SMTPConfig{Host: smtp.Host, Port: smtp.Port, Username: smtp.Username, Password: smtp.Password, TLS: smtp.TLS, FromName: from.Name, FromEmail: from.Email, FQDN: fqdn}}
	keys, err := a.LoadActiveDKIMSigningKeys(ctx)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("load DKIM signing keys", "error", err)
		}
		a.setEmailSender(nil)
		candidate.Users.RequireEmailVerification = false
		return
	}
	sender.DKIMKeys = keys
	a.setEmailSender(sender)
	candidate.Server.Notifications.Email.From = from
	candidate.Users.RequireEmailVerification = a.EmailVerificationRequested
}

func (a *App) applyConfigManagers(ctx context.Context, current, candidate config.Config, changed []string) error {
	changedArea := func(prefix string) bool {
		for _, setting := range changed {
			if setting == prefix || strings.HasPrefix(setting, prefix+".") {
				return true
			}
		}
		return false
	}
	torChanged := changedArea("tor")
	i2pChanged := changedArea("i2p")
	if torChanged || i2pChanged {
		if a.overlayManager == nil {
			return errors.New("overlay manager is unavailable")
		}
		if i2pChanged {
			if err := a.overlayManager.ReconfigureI2P(candidate.Server.I2P); err != nil {
				return fmt.Errorf("apply I2P configuration: %w", err)
			}
		}
		if torChanged {
			if err := a.overlayManager.ReconfigureTor(candidate.Server.Tor); err != nil {
				if i2pChanged {
					if rollbackErr := a.overlayManager.ReconfigureI2P(current.Server.I2P); rollbackErr != nil && a.Logger != nil {
						a.Logger.Error("restore I2P configuration after failed Tor reload", "error", rollbackErr)
					}
				}
				return fmt.Errorf("apply Tor configuration: %w", err)
			}
		}
	}
	if changedArea("server.security.blocklists") {
		if a.blocklists == nil {
			rollbackOverlayConfiguration(a, current, torChanged, i2pChanged)
			return errors.New("blocklist manager is unavailable")
		}
		if err := a.blocklists.Reconfigure(candidate.Server.Security.Blocklists); err != nil {
			rollbackOverlayConfiguration(a, current, torChanged, i2pChanged)
			return fmt.Errorf("apply blocklist configuration: %w", err)
		}
	}
	if changedArea("server.geoip") {
		a.updateGeoIPSettings(candidate.Server.GeoIP)
		if candidate.Server.GeoIP.Enabled && a.geoIPService != nil {
			if err := a.geoIPService.Load(); err != nil && a.Logger != nil {
				a.Logger.Warn("GeoIP configuration applied but databases remain unavailable", "error", err)
			}
		}
	}
	if changedArea("server.trusted_proxies") {
		a.refreshTrustedProxyNetworksFor(ctx, candidate.Server.TrustedProxies.Additional)
	}
	return nil
}

func rollbackOverlayConfiguration(a *App, current config.Config, torChanged, i2pChanged bool) {
	if a.overlayManager == nil {
		return
	}
	if torChanged {
		if err := a.overlayManager.ReconfigureTor(current.Server.Tor); err != nil && a.Logger != nil {
			a.Logger.Error("restore Tor configuration after failed reload", "error", err)
		}
	}
	if i2pChanged {
		if err := a.overlayManager.ReconfigureI2P(current.Server.I2P); err != nil && a.Logger != nil {
			a.Logger.Error("restore I2P configuration after failed reload", "error", err)
		}
	}
}

func preserveRestartRequiredSettings(next *config.Config, current config.Config) {
	next.Server.Address = current.Server.Address
	next.Server.Port = current.Server.Port
	next.Server.PortSpec = current.Server.PortSpec
	next.Server.HTTPSPort = current.Server.HTTPSPort
	next.Server.Daemonize = current.Server.Daemonize
	next.Server.PIDFile = current.Server.PIDFile
	next.Server.SSL.Enabled = current.Server.SSL.Enabled
	next.Server.SSL.Cert = current.Server.SSL.Cert
	next.Server.SSL.Key = current.Server.SSL.Key
	next.Server.SSL.MinVersion = current.Server.SSL.MinVersion
	next.Database = current.Database
	next.SMTPIn = current.SMTPIn
	next.SMTPSubmission = current.SMTPSubmission
	next.SMTPS = current.SMTPS
}

func configReloadStatus(pending bool) string {
	if pending {
		return "restart_required"
	}
	return "reloaded"
}

func requiresConfigRestart(setting string) bool {
	switch setting {
	case "server.address", "server.port", "server.https_port", "server.daemonize", "server.pidfile":
		return true
	case "smtp_in", "smtp_submission", "smtps":
		return true
	}
	if strings.HasPrefix(setting, "smtp_in.") || strings.HasPrefix(setting, "smtp_submission.") || strings.HasPrefix(setting, "smtps.") {
		return true
	}
	if strings.HasPrefix(setting, "server.ssl.") {
		return !strings.HasPrefix(setting, "server.ssl.letsencrypt.")
	}
	return strings.HasPrefix(setting, "db.") || strings.HasPrefix(setting, "database.") || strings.HasPrefix(setting, "server.database.")
}

func changedConfigSettings(current, candidate config.Config) []string {
	var result []string
	collectConfigChanges(reflect.ValueOf(current), reflect.ValueOf(candidate), "", &result)
	if current.Server.OperatorToken != candidate.Server.OperatorToken {
		result = append(result, "server.operator_token")
	}
	sort.Strings(result)
	return compactStrings(result)
}

func collectConfigChanges(left, right reflect.Value, prefix string, result *[]string) {
	if !left.IsValid() || !right.IsValid() {
		if left.IsValid() != right.IsValid() {
			*result = append(*result, prefix)
		}
		return
	}
	if left.Type() != right.Type() {
		*result = append(*result, prefix)
		return
	}
	switch left.Kind() {
	case reflect.Struct:
		t := left.Type()
		for i := 0; i < left.NumField(); i++ {
			field := t.Field(i)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "-" || !field.IsExported() {
				continue
			}
			if name == "" {
				name = strings.ToLower(field.Name[:1]) + field.Name[1:]
			}
			path := name
			if prefix != "" {
				path = prefix + "." + name
			}
			if prefix == "server" && (name == "tor" || name == "i2p") {
				path = name
			}
			collectConfigChanges(left.Field(i), right.Field(i), path, result)
		}
	case reflect.Map:
		keys := make(map[string]reflect.Value, left.Len()+right.Len())
		for _, key := range left.MapKeys() {
			keys[fmt.Sprint(key.Interface())] = key
		}
		for _, key := range right.MapKeys() {
			keys[fmt.Sprint(key.Interface())] = key
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, keyText := range ordered {
			key := keys[keyText]
			l, r := left.MapIndex(key), right.MapIndex(key)
			path := prefix + "." + keyText
			collectConfigChanges(l, r, path, result)
		}
	case reflect.Slice, reflect.Array:
		if !reflect.DeepEqual(left.Interface(), right.Interface()) {
			*result = append(*result, prefix)
		}
	default:
		if !reflect.DeepEqual(left.Interface(), right.Interface()) {
			*result = append(*result, prefix)
		}
	}
}

func compactStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func (a *App) configReloadAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, true); !ok {
		return
	}
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "The request body could not be read.")
			return
		}
		if len(body) != 0 {
			writeAPIError(w, http.StatusBadRequest, "INVALID_REQUEST", "This operation does not accept a request body.")
			return
		}
	}
	if strings.TrimSpace(a.ConfigPath) == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Configuration reload is unavailable in this server process.")
		return
	}
	result, err := a.reloadConfiguration(r.Context(), a.ConfigPath)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Warn("administrator configuration reload failed", "request_id", RequestIDFromContext(r.Context()), "error_type", fmt.Sprintf("%T", err))
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "CONFIGURATION_RELOAD_FAILED", "Configuration could not be reloaded. Review the server configuration and try again.")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
