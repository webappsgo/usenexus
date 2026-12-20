package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	appmode "github.com/webappsgo/usenexus/src/mode"
	"github.com/webappsgo/usenexus/src/server"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type handlerBox struct {
	handler http.Handler
}

type swappableHTTPHandler struct {
	current atomic.Pointer[handlerBox]
}

type connectionCountListener struct {
	net.Listener
	active atomic.Int64
}

type connectionCountConn struct {
	net.Conn
	active *atomic.Int64
	once   sync.Once
}

func (listener *connectionCountListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	listener.active.Add(1)
	return &connectionCountConn{Conn: connection, active: &listener.active}, nil
}

func (connection *connectionCountConn) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(func() { connection.active.Add(-1) })
	return err
}

func (listener *connectionCountListener) Active() int64 {
	return listener.active.Load()
}

func newSwappableHTTPHandler(initial http.Handler) *swappableHTTPHandler {
	dispatcher := &swappableHTTPHandler{}
	dispatcher.Set(initial)
	return dispatcher
}

func (handler *swappableHTTPHandler) Set(next http.Handler) {
	if next == nil {
		next = http.NotFoundHandler()
	}
	handler.current.Store(&handlerBox{handler: next})
}

func (handler *swappableHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	current := handler.current.Load()
	if current == nil || current.handler == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	current.handler.ServeHTTP(w, r)
}

type databaseRecoveryStatus struct {
	mu          sync.RWMutex
	since       time.Time
	markerPath  string
	attempts    int
	lastAttempt time.Time
	nextAttempt time.Time
	exhausted   bool
	requests    int64
	active      int64
}

func (status *databaseRecoveryStatus) recordFailure(attempt int, exhausted bool, interval time.Duration) error {
	now := time.Now().UTC()
	status.mu.Lock()
	status.attempts = attempt
	if status.since.IsZero() {
		status.since = now
	}
	status.lastAttempt = now
	status.exhausted = exhausted
	status.nextAttempt = time.Time{}
	if !exhausted {
		status.nextAttempt = now.Add(interval)
	}
	since, markerPath := status.since, status.markerPath
	status.mu.Unlock()
	if attempt == 1 && markerPath != "" {
		return writeMaintenanceIncident(markerPath, since)
	}
	return nil
}

type maintenanceIncident struct {
	Since time.Time `json:"since"`
}

func readMaintenanceIncident(path string) (time.Time, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	var incident maintenanceIncident
	if err := json.Unmarshal(content, &incident); err != nil {
		return time.Time{}, fmt.Errorf("decode maintenance incident: %w", err)
	}
	if incident.Since.IsZero() {
		return time.Time{}, errors.New("maintenance incident has no start time")
	}
	return incident.Since.UTC(), nil
}

func writeMaintenanceIncident(path string, since time.Time) (resultErr error) {
	if since.IsZero() {
		return errors.New("maintenance incident start time is required")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".maintenance-incident-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary maintenance incident: %w", err))
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := json.NewEncoder(file).Encode(maintenanceIncident{Since: since.UTC()}); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func clearMaintenanceIncident(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (status *databaseRecoveryStatus) beginRequest() func() {
	status.mu.Lock()
	status.requests++
	status.active++
	status.mu.Unlock()
	return func() {
		status.mu.Lock()
		status.active--
		status.mu.Unlock()
	}
}

type startupMaintenanceHealth struct {
	Project     startupHealthProject     `json:"project"`
	Status      string                   `json:"status"`
	Version     string                   `json:"version"`
	GoVersion   string                   `json:"go_version"`
	Build       map[string]string        `json:"build"`
	Mode        string                   `json:"mode"`
	Uptime      string                   `json:"uptime"`
	Timestamp   time.Time                `json:"timestamp"`
	Cluster     map[string]any           `json:"cluster"`
	Features    map[string]any           `json:"features"`
	Stats       map[string]int64         `json:"stats"`
	Maintenance startupHealthMaintenance `json:"maintenance"`
	Checks      map[string]string        `json:"checks"`
}

type startupHealthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type startupHealthMaintenance struct {
	Reason      string                   `json:"reason"`
	Message     string                   `json:"message"`
	Since       time.Time                `json:"since"`
	SelfHealing startupHealthSelfHealing `json:"self_healing"`
}

type startupHealthSelfHealing struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    int        `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

func databaseStartupMaintenanceHandler(cfg config.Config, version string, started time.Time, state *databaseRecoveryStatus, activeConnections func() int64) http.Handler {
	apiVersion := cfg.Server.APIVersion
	adminPath := strings.Trim(cfg.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	healthPaths := map[string]bool{
		"/server/healthz":                            true,
		"/api/healthz":                               true,
		"/api/" + apiVersion + "/server/healthz":     true,
		"/api/" + apiVersion + "/server/healthz.txt": true,
	}
	if cfg.Healthz.Root.Enabled {
		healthPaths["/healthz"] = true
	}
	dashboardPath := "/server/" + adminPath + "/maintenance"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		finishRequest := state.beginRequest()
		defer finishRequest()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if startupRecoverySnapshot(state).exhausted {
			w.Header().Del("Retry-After")
		} else {
			w.Header().Set("Retry-After", retryAfterSeconds(cfg.Server.Maintenance.SelfHealing.RetryInterval))
		}
		w.Header().Set("X-Maintenance-Mode", "true")
		w.Header().Set("X-Maintenance-Reason", "database_connection")
		if healthPaths[r.URL.Path] {
			writeStartupMaintenanceHealth(w, r, cfg, version, started, state, activeConnections)
			return
		}
		if r.URL.Path == dashboardPath {
			writeStartupMaintenancePage(w, cfg, version, started, state, activeConnections, http.StatusOK)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error": "MAINTENANCE",
				"message": "Server is in maintenance mode because the database is unavailable.",
				"details": map[string]any{"reason": "database_connection", "self_healing": !startupRecoverySnapshot(state).exhausted},
			})
			return
		}
		writeStartupMaintenancePage(w, cfg, version, started, state, activeConnections, http.StatusServiceUnavailable)
	})
}

func retryAfterSeconds(value string) string {
	interval, err := time.ParseDuration(value)
	if err != nil || interval < time.Second {
		return "1"
	}
	return fmt.Sprint(int64(interval.Round(time.Second) / time.Second))
}

func writeStartupMaintenanceHealth(w http.ResponseWriter, r *http.Request, cfg config.Config, version string, started time.Time, state *databaseRecoveryStatus, activeConnections func() int64) {
	snapshot := startupRecoverySnapshot(state)
	if activeConnections != nil {
		snapshot.active = activeConnections()
	}
	w.Header().Set("Vary", "Accept, User-Agent")
	health := buildStartupMaintenanceHealth(cfg, version, started, snapshot)
	accept := strings.ToLower(r.Header.Get("Accept"))
	userAgent := strings.ToLower(r.UserAgent())
	explicitFormat := strings.Contains(accept, "text/plain") || strings.Contains(accept, "text/html") || strings.Contains(accept, "application/json")
	textClient := strings.Contains(accept, "text/plain") || strings.HasSuffix(r.URL.Path, ".txt") || (!explicitFormat && maintenanceTextClient(userAgent))
	if textClient {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "project.name: %s\nstatus: maintenance\nversion: %s\ngo_version: %s\nmode: %s\nuptime: %s\ntimestamp: %s\nmaintenance.reason: database_connection\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.attempts: %d\nmaintenance.self_healing.exhausted: %t\nchecks.database: error\n", health.Project.Name, health.Version, health.GoVersion, health.Mode, health.Uptime, health.Timestamp.Format(time.RFC3339), snapshot.since.Format(time.RFC3339), !snapshot.exhausted, snapshot.attempts, snapshot.exhausted)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(accept, "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(health)
		return
	}
	writeStartupMaintenanceHealthHTML(w, cfg, health, snapshot, http.StatusServiceUnavailable)
}

func buildStartupMaintenanceHealth(cfg config.Config, version string, started time.Time, snapshot recoverySnapshot) startupMaintenanceHealth {
	if strings.TrimSpace(version) == "" {
		version = "devel"
	}
	health := startupMaintenanceHealth{
		Project: startupHealthProject{
			Name: "usenexus", Tagline: "Usenet and mailing-list bridge",
			Description: "A self-hosted news server that bridges Usenet and mailing-list workflows.",
		},
		Status: "maintenance", Version: version, GoVersion: goruntime.Version(),
		Build: map[string]string{"commit": "N/A", "date": "N/A"}, Mode: appmode.FormatAppModeLabel(cfg.Server.Mode, cfg.Server.DebugEnabled),
		Uptime: formatMaintenanceUptime(time.Since(started)), Timestamp: time.Now().UTC(),
		Cluster:  map[string]any{"enabled": false},
		Features: map[string]any{"tor": map[string]any{"enabled": false, "running": false, "status": "disabled", "hostname": ""}, "i2p": map[string]any{"enabled": false, "running": false, "status": "disabled", "hostname": ""}, "geoip": cfg.Server.GeoIP.Enabled, "multi_user": cfg.Users.Enabled, "organizations": cfg.Server.Orgs.Enabled, "custom_domains": cfg.Server.Features.CustomDomains.MaxDomainsPerUser > 0 || cfg.Server.Features.CustomDomains.MaxDomainsPerOrg > 0},
		Stats:    map[string]int64{"requests_total": snapshot.requests, "requests_24h": snapshot.requests, "active_connections": snapshot.active},
		Maintenance: startupHealthMaintenance{
			Reason: "database_connection", Message: "Database connection failed", Since: snapshot.since,
			SelfHealing: startupHealthSelfHealing{Enabled: !snapshot.exhausted, Exhausted: snapshot.exhausted, Attempts: snapshot.attempts, LastAttempt: snapshot.lastPtr(), NextAttempt: snapshot.nextPtr()},
		},
		Checks: map[string]string{"database": "error", "disk": "ok", "config": "ok"},
	}
	return health
}

func maintenanceTextClient(userAgent string) bool {
	for _, client := range []string{"curl", "wget", "go-http-client", "python-requests", "httpie"} {
		if strings.Contains(userAgent, client) {
			return true
		}
	}
	return false
}

func writeStartupMaintenanceHealthHTML(w http.ResponseWriter, cfg config.Config, health startupMaintenanceHealth, snapshot recoverySnapshot, statusCode int) {
	language := i18n.NormalizeLanguage(cfg.Server.I18N.DefaultLanguage)
	data := struct {
		Name, Language, Direction, Title, Message, StatusLabel, StatusValue, ModeLabel, Mode, Database, Error, RetryLabel, RetryValue, RecoveryLabel, RecoveryValue, HealthLink string
	}{
		Name: health.Project.Name, Language: language, Direction: i18n.Direction(language),
		Title:       i18n.Translate(language, "health.maintenance_title"),
		Message:     i18n.Translate(language, "health.database_unavailable"),
		StatusLabel: i18n.Translate(language, "health.status"),
		StatusValue: i18n.Translate(language, "health.maintenance"),
		ModeLabel:   i18n.Translate(language, "cli.running_in_mode_label"),
		Mode:        health.Mode, Database: i18n.Translate(language, "health.database"),
		Error:         i18n.Translate(language, "common.error"),
		RetryLabel:    i18n.Translate(language, "health.recovery_attempts"),
		RetryValue:    fmt.Sprint(snapshot.attempts),
		RecoveryLabel: i18n.Translate(language, "health.recovery_state"),
		HealthLink:    i18n.Translate(language, "health.status"),
	}
	if snapshot.exhausted {
		data.RecoveryValue = i18n.Translate(language, "health.recovery_exhausted")
	} else {
		data.RecoveryValue = i18n.Translate(language, "health.recovery_running")
	}
	const page = `<!doctype html><html lang="{{.Language}}" dir="{{.Direction}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>{{.Name}} - {{.Title}}</title><style>body{font:1rem/1.5 system-ui,sans-serif;margin:0;padding:1rem;background:#f4f6f8;color:#17212b}main{box-sizing:border-box;max-width:48rem;margin:8vh auto;padding:clamp(1rem,4vw,2rem);background:white;border:1px solid #cbd5df;border-radius:.75rem}h1{font-size:clamp(1.5rem,5vw,2.25rem)}dl{display:grid;grid-template-columns:minmax(9rem,1fr) 2fr;gap:.5rem 1rem}dt{font-weight:700}dd{margin:0}@media(max-width:32rem){dl{grid-template-columns:1fr;gap:.2rem}dd{margin-bottom:.75rem}}</style></head><body><main><h1>{{.Title}}</h1><p>{{.Message}}</p><dl><dt>{{.StatusLabel}}</dt><dd>{{.StatusValue}}</dd><dt>{{.ModeLabel}}</dt><dd>{{.Mode}}</dd><dt>{{.Database}}</dt><dd>{{.Error}}</dd><dt>{{.RetryLabel}}</dt><dd>{{.RetryValue}}</dd><dt>{{.RecoveryLabel}}</dt><dd>{{.RecoveryValue}}</dd></dl><p><a href="/server/healthz">{{.HealthLink}}</a></p></main></body></html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = template.Must(template.New("startup-health").Parse(page)).Execute(w, data)
}

type recoverySnapshot struct {
	since       time.Time
	attempts    int
	lastAttempt time.Time
	nextAttempt time.Time
	exhausted   bool
	requests    int64
	active      int64
}

func maintenanceRecoveryDetails(snapshot recoverySnapshot, priorSince, now time.Time) (string, time.Duration) {
	if snapshot.attempts == 0 && priorSince.IsZero() {
		return "", 0
	}
	cause, since := "operator_restart", priorSince
	if snapshot.attempts > 0 {
		cause = "self_healing"
		since = snapshot.since
	}
	if since.IsZero() {
		return cause, 0
	}
	duration := now.Sub(since)
	if duration < 0 {
		duration = 0
	}
	return cause, duration
}

func startupRecoverySnapshot(status *databaseRecoveryStatus) recoverySnapshot {
	status.mu.RLock()
	defer status.mu.RUnlock()
	return recoverySnapshot{since: status.since, attempts: status.attempts, lastAttempt: status.lastAttempt, nextAttempt: status.nextAttempt, exhausted: status.exhausted, requests: status.requests, active: status.active}
}

func (snapshot recoverySnapshot) lastPtr() *time.Time {
	if snapshot.lastAttempt.IsZero() {
		return nil
	}
	return &snapshot.lastAttempt
}

func (snapshot recoverySnapshot) nextPtr() *time.Time {
	if snapshot.nextAttempt.IsZero() {
		return nil
	}
	return &snapshot.nextAttempt
}

func writeStartupMaintenancePage(w http.ResponseWriter, cfg config.Config, version string, started time.Time, state *databaseRecoveryStatus, activeConnections func() int64, statusCode int) {
	snapshot := startupRecoverySnapshot(state)
	if activeConnections != nil {
		snapshot.active = activeConnections()
	}
	health := buildStartupMaintenanceHealth(cfg, version, started, snapshot)
	w.Header().Set("Vary", "Accept, User-Agent")
	writeStartupMaintenanceHealthHTML(w, cfg, health, snapshot, statusCode)
}

func formatMaintenanceUptime(value time.Duration) string {
	if value < 0 {
		value = 0
	}
	return value.Round(time.Second).String()
}

func openStoreWithRecovery(ctx context.Context, cfg config.Config, dsn, path string, logger interface{ Error(string, ...any) }, status *databaseRecoveryStatus, listenerErrors <-chan error, opener func(context.Context, string, string, string) (*store.Store, error), initialize func(context.Context, *store.Store) error, onExhausted func(context.Context, int) error) (*store.Store, error) {
	interval, err := time.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval)
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	limit := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	for attempt := 1; ; attempt++ {
		db, openErr := opener(ctx, cfg.Database.Driver, dsn, path)
		if openErr == nil && db.IsDegraded() {
			return db, nil
		}
		if openErr == nil {
			openErr = db.Ping(ctx, store.ServerOwner)
		}
		if openErr == nil {
			openErr = db.Write(ctx, store.ServerOwner, func(context.Context, store.WriteTx) error { return nil })
		}
		if openErr == nil && cfg.Users.Enabled {
			openErr = db.EnsureUserActivationSchema(ctx)
		}
		if openErr == nil && initialize != nil {
			openErr = initialize(ctx, db)
		}
		if openErr == nil {
			return db, nil
		}
		if db != nil {
			_ = db.Close()
		}
		exhausted := limit > 0 && attempt >= limit
		if err := status.recordFailure(attempt, exhausted, interval); err != nil {
			logger.Error("persist startup maintenance incident", "error", err)
		}
		if attempt == 1 {
			logger.Error("database initialization failed; serving maintenance status while recovery is attempted", "error", openErr)
		}
		if exhausted {
			logger.Error("server.self_healing_exhausted", "reason", "database_connection", "attempts", attempt)
			if onExhausted != nil {
				if auditErr := onExhausted(ctx, attempt); auditErr != nil {
					logger.Error("record database recovery exhaustion audit event", "error", auditErr)
				}
			}
		}
		timer := time.NewTimer(interval)
		if exhausted {
			timer.Stop()
			select {
			case <-ctx.Done():
				return nil, nil
			case listenerErr := <-listenerErrors:
				return nil, fmt.Errorf("HTTP listener failed during database recovery: %w", listenerErr)
			}
		}
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, nil
		case listenerErr := <-listenerErrors:
			if !timer.Stop() {
				<-timer.C
			}
			return nil, fmt.Errorf("HTTP listener failed during database recovery: %w", listenerErr)
		case <-timer.C:
		}
	}
}

type startupEmailSender interface {
	Configured() bool
	Send(context.Context, service.EmailMessage) error
}

func startupMaintenanceEmailSender(cfg config.Config) service.EmailSender {
	smtp := cfg.Server.Notifications.Email.SMTP
	from := cfg.Server.Notifications.Email.From
	appName, _, fqdn := startupMaintenanceEmailIdentity(cfg)
	if from.Name == "" {
		from.Name = appName
	}
	if from.Email == "" && fqdn != "" {
		from.Email = "no-reply@" + fqdn
	}
	return service.EmailSender{Config: service.SMTPConfig{Host: smtp.Host, Port: smtp.Port, Username: smtp.Username, Password: smtp.Password, TLS: smtp.TLS, FromName: from.Name, FromEmail: from.Email, FQDN: fqdn}}
}

func notifySelfHealingExhausted(ctx context.Context, cfg config.Config, attempts int, sender startupEmailSender) error {
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if sender == nil || !sender.Configured() || recipient == "" {
		return nil
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return sender.Send(notifyCtx, service.EmailMessage{
		To:      recipient,
		Subject: "usenexus database recovery requires operator action",
		Text:    fmt.Sprintf("The server could not recover its database after %d attempts. It remains in maintenance mode. Correct the database connection and restart the usenexus service.", attempts),
	})
}

func notifyMaintenanceRecovered(ctx context.Context, cfg config.Config, configDir string, duration time.Duration, cause, status string, sender startupEmailSender, logger *slog.Logger) error {
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if sender == nil || !sender.Configured() || recipient == "" {
		return nil
	}
	if duration < 0 {
		duration = 0
	}
	appName, appURL, fqdn := startupMaintenanceEmailIdentity(cfg)
	if fqdn == "" || appURL == "" {
		if logger != nil {
			logger.Warn("maintenance recovery email skipped because no public origin resolved")
		}
		return nil
	}
	message, err := server.EmailMessageFromTemplate(
		filepath.Join(configDir, "template", "email"), logger, "maintenance_recovered", recipient,
		appName, appURL, fqdn,
		map[string]string{
			"recovery_cause":    cause,
			"recovery_duration": duration.Round(time.Second).String(),
			"recovery_time":     time.Now().UTC().Format(time.RFC3339),
			"status":            status,
		},
	)
	if err != nil {
		return fmt.Errorf("render maintenance recovery email: %w", err)
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	message.To = recipient
	return sender.Send(notifyCtx, message)
}

func startupMaintenanceEmailIdentity(cfg config.Config) (appName, appURL, fqdn string) {
	appName = strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "usenexus"
	}
	origin := strings.TrimSpace(cfg.Server.PublicOrigin)
	if parsed, err := url.Parse(origin); err == nil && parsed.Scheme != "" && parsed.Hostname() != "" {
		appURL = strings.TrimRight(parsed.String(), "/")
		fqdn = parsed.Hostname()
	}
	if fqdn == "" {
		for _, candidate := range strings.Split(os.Getenv("DOMAIN"), ",") {
			host, _, err := server.NormalizeDomainEntry(candidate, cfg.Server.Mode)
			if err == nil {
				fqdn = host
				break
			}
		}
	}
	if appURL != "" || fqdn == "" {
		return appName, appURL, fqdn
	}
	scheme, port := "http", cfg.Server.Port
	if cfg.Server.SSL.Enabled || cfg.Server.Port == 443 || cfg.Server.HTTPSPort > 0 {
		scheme, port = "https", cfg.Server.HTTPSPort
	}
	host := fqdn
	if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	defaultPort := scheme == "http" && port == 80 || scheme == "https" && port == 443
	if port > 0 && !defaultPort {
		host = net.JoinHostPort(strings.Trim(host, "[]"), fmt.Sprint(port))
	}
	basePath := strings.TrimSpace(cfg.Server.BaseURL)
	if basePath == "" {
		basePath = strings.TrimSpace(cfg.Web.BaseURL)
	}
	appURL = scheme + "://" + host + strings.TrimRight(basePath, "/")
	return appName, appURL, fqdn
}
