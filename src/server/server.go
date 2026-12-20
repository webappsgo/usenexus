package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/adminroute"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	graphqlapi "github.com/webappsgo/usenexus/src/graphql"
	"github.com/webappsgo/usenexus/src/logdelivery"
	"github.com/webappsgo/usenexus/src/server/blocklist"
	"github.com/webappsgo/usenexus/src/server/geoip"
	"github.com/webappsgo/usenexus/src/server/overlay"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	swaggerapi "github.com/webappsgo/usenexus/src/swagger"
	"golang.org/x/crypto/acme/autocert"
)

type App struct {
	Config                     config.Config
	configMu                   sync.RWMutex
	configGenerationMu         sync.RWMutex
	routerMu                   sync.RWMutex
	configReloadMu             sync.Mutex
	restartStateMu             sync.RWMutex
	restartSignal              chan<- struct{}
	restoreSignal              chan<- RestoreJob
	restoreSignalMu            sync.Mutex
	restoreQueued              bool
	pendingRestart             bool
	restartSettings            []string
	configWatcherMu            sync.Mutex
	configWatcherCancel        context.CancelFunc
	configWatcherContext       context.Context
	configWatcherPath          string
	operatorTokenMu            sync.RWMutex
	emailSenderMu              sync.RWMutex
	clusterTokenFlashMu        sync.Mutex
	clusterTokenFlashes        map[string]clusterTokenFlash
	AuditLog                   *audit.Writer
	Store                      *store.Store
	rateLimiter                RateLimiter
	cacheBackend               CacheBackend
	cacheMu                    sync.RWMutex
	cacheFallback              bool
	cacheWarned                bool
	userActivitySchemaOnce     sync.Once
	userActivitySchemaErr      error
	Logger                     *slog.Logger
	PanicStackLogger           func(string, string)
	router                     chi.Router
	started                    time.Time
	startedElevated            bool
	version                    string
	commitID                   string
	instanceID                 string
	buildDate                  string
	SetupToken                 string
	SetupTokenPath             string
	operatorToken              string
	EmailTemplateDir           string
	SMTPConfigPath             string
	ConfigPath                 string
	BackupDir                  string
	DataDir                    string
	ArticleSpoolDir            string
	LogDir                     string
	EmailVerificationRequested bool
	installationKey            []byte
	installationKeyState       atomic.Pointer[installationKeyMaterial]
	pendingDatabaseMu          sync.RWMutex
	pendingDatabase            *config.DatabaseConfig
	EmailSender                interface {
		Configured() bool
		Test(context.Context) error
		Send(context.Context, service.EmailMessage) error
	}
	loginMu               sync.Mutex
	profileTokenFlashMu   sync.Mutex
	profileTokenFlashes   map[string]adminProfileTokenFlash
	emailTestFlashMu      sync.Mutex
	emailTestFlashes      map[string]adminEmailTestFlash
	setupMu               sync.Mutex
	setupTokenMu          sync.RWMutex
	externalAuthMu        sync.Mutex
	externalAuthPending   map[string]externalAuthPending
	oidcAuthPending       map[string]oidcAuthTransaction
	samlLogoutPending     map[string]samlLogoutTransaction
	rateLimitMu           sync.RWMutex
	reportLimitMu         sync.Mutex
	reportBuckets         map[string]reportTokenBucket
	loginAttempts         map[string]loginWindow
	dummyPasswordHash     string
	totpPending           map[string]pendingTOTP
	pendingPasskeys       map[string]pendingPasskey
	domainTXTLookup       func(context.Context, string) ([]string, error)
	domainTLSConfig       func() *tls.Config
	domainHTTPHandler     func(http.Handler) http.Handler
	issueDomainCert       func(context.Context, string) error
	issueDNSDomainCert    func(context.Context, store.CustomDomain) error
	domainCacheMu         sync.RWMutex
	domainCache           map[string]domainCacheEntry
	domainACMEMu          sync.Mutex
	domainACMEManagerMu   sync.RWMutex
	domainACMEManager     *autocert.Manager
	domainOperationMu     sync.Mutex
	domainOperations      map[string][]time.Time
	publicIPMu            sync.RWMutex
	publicIPs             publicIPInfo
	cloudflareAPIBaseURL  string
	trustedProxyMu        sync.RWMutex
	trustedProxyNetworks  []*net.IPNet
	learnedOriginsMu      sync.RWMutex
	learnedOrigins        []string
	learnedOriginsAt      time.Time
	originSamplesMu       sync.Mutex
	originSamples         map[string]originSample
	graphQLHandler        http.Handler
	activeRequests        atomic.Int64
	graphQLMu             sync.RWMutex
	metricsState          *metricsState
	activeConnectionCount func() int64
	geoIPService          *geoip.Service
	geoIPConfigMu         sync.RWMutex
	geoIPConfig           config.GeoIPConfig
	geoIPWarnMu           sync.Mutex
	geoIPWarnedAt         time.Time
	healthRegistry        *healthRegistry
	notificationSockets   *notificationSocketRegistry
	blocklists            *blocklist.Manager
	overlayManager        *overlay.Manager
	schedulerMu           sync.RWMutex
	schedulerTasks        map[string]scheduledTask
	schedulerNodeID       string
	notificationMonitorMu sync.Mutex
	databaseMonitor       databaseNotificationState
	diskMonitor           map[string]diskNotificationState
	schedulerConfigMu     sync.RWMutex
	schedulerCtx          context.Context
	schedulerCancel       context.CancelFunc
	schedulerStopping     bool
	schedulerWG           sync.WaitGroup
	schedulerChanged      chan struct{}
	restoreMaintenance    atomic.Bool
	submissionGuard       submissionGuard
}

type RestoreJob func(context.Context) error

func (a *App) SetAuditLogger(writer *audit.Writer) {
	a.AuditLog = writer
	if writer == nil || a.Store == nil {
		return
	}
	ctx := context.Background()
	migrations, err := a.Store.PendingAdminUsernameMigrations(ctx)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("load administrator username migration audit events", "error", err)
		}
		return
	}
	for _, migration := range migrations {
		entry := audit.Entry{
			Event: "admin.username_route_conflict_migrated", Category: "users", Severity: "warn",
			Actor:   audit.Actor{Type: "system"},
			Target:  map[string]any{"type": "admin", "id": migration.AdminID},
			Details: map[string]any{"old_username": migration.OldUsername, "new_username": migration.NewUsername},
			Result:  "success",
		}
		if err := writer.Append(ctx, entry); err != nil {
			if a.Logger != nil {
				a.Logger.Error("append administrator username migration audit event", "admin_id", migration.AdminID, "error", err)
			}
			continue
		}
		if err := a.Store.MarkAdminUsernameMigrationLogged(ctx, migration.ID); err != nil && a.Logger != nil {
			a.Logger.Error("mark administrator username migration audit event", "admin_id", migration.AdminID, "error", err)
		}
	}
}

func (a *App) SetLokiStatusProvider(provider func() map[string]any) {
	if a.metricsState != nil {
		a.metricsState.lokiStatusProvider = provider
	}
}

func (a *App) SetRemoteLogDroppedProvider(provider func() uint64) {
	if a.metricsState != nil {
		a.metricsState.remoteLogDroppedProvider = provider
	}
}

func (a *App) recordAudit(r *http.Request, entry audit.Entry) {
	if entry.Actor.Type == "" {
		entry.Actor.Type = "anonymous"
	}
	if r != nil {
		entry.Actor.IP = a.clientIP(r)
		if a.configSnapshot().Server.Logs.Audit.IncludeUserAgent {
			entry.Actor.UserAgent = r.UserAgent()
		}
		if entry.Source == "" {
			entry.Source = "web"
			if strings.HasPrefix(r.URL.Path, "/api/") {
				entry.Source = "api"
			}
			if source, ok := r.Context().Value(auditSourceContextKey{}).(string); ok && source != "" {
				entry.Source = source
			}
		}
	}
	if entry.Result == "" {
		entry.Result = "success"
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	if err := appendOrganizationAuditEntry(ctx, a.Store, entry); err != nil && a.Logger != nil {
		a.Logger.Error("append organization audit event", "event", entry.Event, "error", err)
	}
	if a.AuditLog == nil {
		return
	}
	if err := a.AuditLog.Append(ctx, entry); err != nil {
		if a.Logger != nil {
			a.Logger.Error("append audit event", "event", entry.Event, "error", err)
		}
	}
}

type domainCacheEntry struct {
	domain    store.CustomDomain
	err       error
	expiresAt time.Time
}

func (a *App) SetEmailTemplateDir(configDir string) {
	a.EmailTemplateDir = filepath.Join(configDir, "template", "email")
}

func (a *App) SetSMTPConfigPath(configPath string) {
	a.SMTPConfigPath = configPath
}

func (a *App) SetBackupOptions(configPath, backupDir, dataDir string) {
	a.ConfigPath = configPath
	a.BackupDir = backupDir
	a.DataDir = dataDir
}

func (a *App) SetArticleSpoolDir(spoolDir string) {
	a.ArticleSpoolDir = spoolDir
}

func (a *App) SetLogDir(logDir string) {
	a.LogDir = logDir
}

func (a *App) SetBuildMetadata(version, commitID, buildDate string) {
	a.version, a.commitID, a.buildDate = version, commitID, buildDate
}

func (a *App) SetActiveConnectionCount(provider func() int64) {
	if provider == nil {
		a.activeConnectionCount = nil
		return
	}
	a.activeConnectionCount = func() int64 {
		count := provider()
		if a.metricsState != nil {
			count += a.metricsState.activeConnections.Load()
		}
		return count
	}
}

func New(cfg config.Config, data *store.Store, logger *slog.Logger, setupToken, setupPath string, installationKey []byte) *App {
	if logger == nil {
		logger = slog.Default()
	}
	_, normalizedDomains, invalidDomains := normalizeDomainEntries(os.Getenv("DOMAIN"), cfg.Server.Mode)
	for _, entry := range normalizedDomains {
		logger.Info("normalized DOMAIN entry", "entry", entry)
	}
	if hostname := strings.TrimSpace(os.Getenv("HOSTNAME")); hostname != "" && !validEnvironmentHostname(hostname, cfg.Server.Mode) {
		invalidDomains = append(invalidDomains, hostname)
	}
	if len(invalidDomains) > 0 {
		logger.Warn("invalid DOMAIN or HOSTNAME entries ignored", "count", len(invalidDomains))
	}
	app := &App{Config: cfg, Store: data, rateLimiter: data, Logger: logger, started: time.Now(), version: "devel", commitID: "N/A", buildDate: "N/A", SetupToken: setupToken, SetupTokenPath: setupPath, operatorToken: cfg.Server.OperatorToken, installationKey: installationKey, loginAttempts: make(map[string]loginWindow), reportBuckets: make(map[string]reportTokenBucket), profileTokenFlashes: make(map[string]adminProfileTokenFlash), totpPending: make(map[string]pendingTOTP), pendingPasskeys: make(map[string]pendingPasskey), externalAuthPending: make(map[string]externalAuthPending), oidcAuthPending: make(map[string]oidcAuthTransaction), samlLogoutPending: make(map[string]samlLogoutTransaction), EmailVerificationRequested: cfg.Users.RequireEmailVerification, geoIPConfig: cloneGeoIPConfig(cfg.Server.GeoIP), healthRegistry: newHealthRegistry(), notificationSockets: newNotificationSocketRegistry(), overlayManager: overlay.New(logger, cfg.Server)}
	app.installationKeyState.Store(&installationKeyMaterial{key: append([]byte(nil), installationKey...)})
	app.metricsState = newMetricsState(app)
	if instanceID, err := randomClusterID(); err != nil {
		app.Logger.Error("generate process instance ID", "error", err)
	} else {
		app.instanceID = instanceID
	}
	if data != nil {
		data.SetDBMetricObserver(func(query string, duration time.Duration, err error, rowsAffected *int64) {
			app.metricsState.observeDatabase(query, duration, err)
			settings := app.configSnapshot()
			if !settings.Server.DebugEnabled || !settings.Debug.LogQueries {
				return
			}
			attributes := []any{"query", logdelivery.RedactText(query, logdelivery.SecretValues(settings)), "duration_ms", duration.Milliseconds()}
			if rowsAffected != nil {
				attributes = append(attributes, "rows_affected", *rowsAffected)
			}
			if err != nil {
				attributes = append(attributes, "error", logdelivery.RedactText(err.Error(), logdelivery.SecretValues(settings)))
			}
			app.Logger.Debug("db query", attributes...)
		})
		roleDefinitions := make(map[string][]string, len(cfg.Users.Roles.Available))
		for _, roleName := range cfg.Users.Roles.Available {
			if permissions, ok := cfg.Users.Roles.Permissions[roleName]; ok {
				roleDefinitions[roleName] = permissions
			} else if roleName != "admin" && roleName != "moderator" && roleName != "user" {
				roleDefinitions[roleName] = []string{}
			}
		}
		if err := data.SeedCustomServerRoles(context.Background(), roleDefinitions); err != nil {
			app.Logger.Error("unable to seed custom regular-user roles", "error", err)
		}
		defaultRole := cfg.Users.Roles.Default
		if defaultRole == "" {
			defaultRole = "user"
		}
		if err := data.SetDefaultUserRole(context.Background(), defaultRole); err != nil {
			app.Logger.Error("unable to set default regular-user role", "error", err)
		}
	}
	app.Logger = logger
	if data != nil {
		app.geoIPService = geoip.New(filepath.Join(data.DataDirectory(), "security", "geoip"))
		app.healthRegistry.register("database", true, func(ctx context.Context) string {
			if data.Ping(ctx, store.ServerOwner) != nil && !data.IsDegraded() {
				return "error"
			}
			if data.IsDegraded() {
				return "degraded"
			}
			return "ok"
		})
		app.healthRegistry.register("disk", true, diskHealthCheck(data.DataDirectory()))
		if cfg.Server.GeoIP.Enabled {
			if err := app.geoIPService.Load(); err != nil {
				app.Logger.Warn("GeoIP databases are unavailable; country blocking will fail open", "error", err)
			}
		}
	}
	app.healthRegistry.register("cache", false, app.cacheHealthCheck)
	app.healthRegistry.register("scheduler", false, nil)
	app.healthRegistry.register("geoip_country", false, app.geoIPHealthCheck)
	app.healthRegistry.register("geoip_city", false, app.geoIPHealthCheck)
	app.healthRegistry.register("geoip_asn", false, app.geoIPHealthCheck)
	app.healthRegistry.register("server_token", false, func(context.Context) string {
		if app.configSnapshot().Server.OperatorTokenInvalid {
			return "degraded"
		}
		return "ok"
	})
	app.healthRegistry.set("scheduler", "error")
	app.healthRegistry.refresh(context.Background())
	app.domainTXTLookup = net.DefaultResolver.LookupTXT
	app.refreshTrustedProxyNetworks(context.Background())
	app.initCustomDomainACME()
	dummyHash, err := service.HashPassword("not-a-valid-usenexus-login-password")
	if err != nil {
		app.Logger.Error("prepare credential verification", "error", err)
	} else {
		app.dummyPasswordHash = dummyHash
	}
	app.router = app.routes()
	app.rebuildGraphQLHandler(cfg)
	return app
}

func (a *App) Handler() http.Handler {
	a.configWatcherMu.Lock()
	watcherContext := a.configWatcherContext
	a.configWatcherMu.Unlock()
	if watcherContext != nil && a.ConfigPath != "" {
		a.startConfigWatcher(watcherContext, a.ConfigPath)
	}
	routerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.Store != nil && a.Store.IsMirrorSyncing() && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "MAINTENANCE", "message": "The database mirror is synchronizing.", "details": map[string]string{"reason": "database_sync"}})
			return
		}
		if a.restoreMaintenance.Load() && !isRestoreHealthEndpoint(r.URL.Path, a.configSnapshot().Server.APIVersion) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "60")
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeAPIError(w, http.StatusServiceUnavailable, "MAINTENANCE", "The server is temporarily unavailable for a verified restore.")
			} else {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5;url=/server/` + a.configSnapshot().Server.AdminPath + `/backup"><title>Restore in progress · usenexus</title></head><body><main id="main-content" class="site-main"><h1>Restore in progress</h1><p>The server is temporarily unavailable while the verified backup is restored. This page will reload automatically.</p></main></body></html>`
				_, _ = w.Write([]byte(page))
			}
			return
		}
		if _, cookieErr := r.Cookie(a.adminSessionCookieName()); cookieErr == nil {
			if session, _, ok := a.currentAdmin(r); ok && session.MustChangePassword && !a.forcedPasswordChangeRouteAllowed(r) {
				if isAPIPath(r.URL.Path, a.configSnapshot().Server.APIVersion) {
					writeAPIError(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Change the administrator password before continuing.")
				} else {
					http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
				}
				return
			}
		}
		if _, cookieErr := r.Cookie(a.userSessionCookieName()); cookieErr == nil {
			if session, _, ok := a.currentUser(r); ok && session.MustChangePassword && !a.forcedPasswordChangeRouteAllowed(r) {
				if isAPIPath(r.URL.Path, a.configSnapshot().Server.APIVersion) {
					writeAPIError(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Change the account password before continuing.")
				} else {
					http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
				}
				return
			}
		}
		a.routerSnapshot().ServeHTTP(w, r)
	})
	handler := a.contentNegotiationMiddleware(routerHandler)
	{
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !a.configSnapshot().Server.DebugEnabled {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/debug" || strings.HasPrefix(r.URL.Path, "/debug/") {
				a.debugHandler(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	protectedHandler := a.rateLimitMiddleware(a.geoIPMiddleware(a.customDomainMiddleware(handler)))
	protectedHandler = a.IPBlockMiddleware(a.clientIP)(protectedHandler)
	if a.blocklists != nil {
		protectedHandler = a.blocklists.Middleware(a.clientIP, func(_ *http.Request, address netip.Addr) bool {
			return a.isIPAllowlisted(address)
		}, nil, func(r *http.Request, key string) string {
			return i18n.Translate(requestLanguage(r), key)
		})(protectedHandler)
	}
	handler = a.apiTextFallbackMiddleware(a.securityHeaders(a.requestIDMiddleware(PathSecurityMiddleware(protectedHandler))))
	if a.domainHTTPHandler != nil {
		handler = a.domainHTTPHandler(handler)
	}
	handler = a.torResponseMiddleware(handler)
	handler = a.languagePreferenceMiddleware(handler)
	handler = a.corsMiddleware(handler)
	handler = a.redactSecurityStatusTokenMiddleware(handler)
	handler = a.recoverMiddleware(a.pageChromeMiddleware(a.accessLogMiddleware(a.configGenerationHandler(handler))))
	handler = a.httpRuntimeLimitsMiddleware(handler)
	handler = a.responseCompressionMiddleware(handler)
	buildHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", a.assetStamp())
		handler.ServeHTTP(w, r)
	})
	return a.baseURLMiddleware(a.submissionGuard.Middleware(a, buildHandler))
}

func isRestoreHealthEndpoint(path, apiVersion string) bool {
	if path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" {
		return true
	}
	healthPath := "/api/" + apiVersion + "/server/healthz"
	return path == healthPath || path == healthPath+".txt"
}

func (a *App) SetRestoreMaintenanceMode(enabled bool) {
	a.restoreMaintenance.Store(enabled)
	if a.healthRegistry != nil {
		a.healthRegistry.refresh(context.Background())
	}
}

func (a *App) configGenerationHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setupPagePost := strings.HasPrefix(r.URL.Path, "/server/") && strings.HasSuffix(r.URL.Path, "/setup")
		setupConfigPost := strings.HasSuffix(r.URL.Path, "/setup/config") || strings.HasSuffix(r.URL.Path, "/setup/services")
		networkSettingsChange := (r.Method == http.MethodPost || r.Method == http.MethodPatch) && strings.HasSuffix(r.URL.Path, "/network")
		clusterSettingsChange := r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/nodes/settings")
		clusterNodeChange := r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/nodes/")
		complianceSettingsChange := r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/compliance/standards")
		if (r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/server/config/reload") || setupPagePost || setupConfigPost || clusterSettingsChange)) || networkSettingsChange || clusterNodeChange || complianceSettingsChange {
			next.ServeHTTP(w, r)
			return
		}
		a.configGenerationMu.RLock()
		defer a.configGenerationMu.RUnlock()
		next.ServeHTTP(w, r)
	})
}

type securityStatusTokenContextKey struct{}

func (a *App) redactSecurityStatusTokenMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/server/security/report/") {
			next.ServeHTTP(w, r)
			return
		}
		query := r.URL.Query()
		token := query.Get("token")
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		query.Set("token", "[redacted]")
		cloned := r.Clone(context.WithValue(r.Context(), securityStatusTokenContextKey{}, token))
		urlCopy := *r.URL
		urlCopy.RawQuery = query.Encode()
		cloned.URL = &urlCopy
		next.ServeHTTP(w, cloned)
	})
}

func (a *App) CloseGeoIP() error {
	if a.geoIPService == nil {
		return nil
	}
	return a.geoIPService.Close()
}

func (a *App) StartOverlays(ctx context.Context, configDir, dataDir, logDir string) error {
	if a.overlayManager == nil {
		return errors.New("overlay manager is not initialized")
	}
	a.configWatcherMu.Lock()
	a.configWatcherContext = ctx
	a.configWatcherMu.Unlock()
	return a.overlayManager.Start(ctx, configDir, dataDir, logDir, a.Handler())
}

// StartupOverlayURLs returns active public overlay URLs for the startup banner.
func (a *App) StartupOverlayURLs() (string, string) {
	if a.overlayManager == nil {
		return "", ""
	}
	tor, i2p := a.overlayManager.Snapshot()
	var torURL, i2pURL string
	if tor.Running && tor.Hostname != "" {
		torURL = "http://" + tor.Hostname
	}
	if i2p.Running && i2p.Hostname != "" {
		i2pURL = "http://" + i2p.Hostname
	}
	return torURL, i2pURL
}

func (a *App) CloseOverlays() error {
	a.stopConfigWatcher()
	if a.overlayManager == nil {
		return nil
	}
	return a.overlayManager.Close()
}

func cloneGeoIPConfig(settings config.GeoIPConfig) config.GeoIPConfig {
	copy := settings
	copy.DenyCountries = append([]string(nil), settings.DenyCountries...)
	copy.AllowCountries = append([]string(nil), settings.AllowCountries...)
	copy.Presets = make(map[string][]string, len(settings.Presets))
	for name, countries := range settings.Presets {
		copy.Presets[name] = append([]string(nil), countries...)
	}
	return copy
}

func (a *App) geoIPSettings() config.GeoIPConfig {
	a.geoIPConfigMu.RLock()
	defer a.geoIPConfigMu.RUnlock()
	return cloneGeoIPConfig(a.geoIPConfig)
}

func (a *App) updateGeoIPSettings(settings config.GeoIPConfig) {
	a.geoIPConfigMu.Lock()
	a.geoIPConfig = cloneGeoIPConfig(settings)
	a.geoIPConfigMu.Unlock()
	a.healthRegistry.refresh(context.Background())
}

func (a *App) geoIPHealthCheck(context.Context) string {
	if a.geoIPService == nil || !a.geoIPService.Available() {
		return "error"
	}
	fresh, err := a.geoIPService.Fresh(time.Now().UTC())
	if err != nil {
		return "error"
	}
	if !fresh {
		return "degraded"
	}
	return "ok"
}

func (a *App) isIPAllowlisted(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	for _, entry := range a.configSnapshot().Server.Security.Allowlist {
		prefix, err := parseAllowlistPrefix(entry.CIDR)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func parseAllowlistPrefix(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func (a *App) GeoIPBlocked(address netip.Addr) bool {
	settings := a.geoIPSettings()
	if !settings.Enabled || a.geoIPService == nil || a.isIPAllowlisted(address) {
		return false
	}
	blocked, record, err := a.geoIPService.Blocked(address, settings.DenyCountries, settings.AllowCountries)
	if err != nil {
		a.geoIPWarnMu.Lock()
		if time.Since(a.geoIPWarnedAt) >= 5*time.Minute {
			a.Logger.Warn("GeoIP lookup failed; continuing without country blocking", "error", err)
			a.geoIPWarnedAt = time.Now()
		}
		a.geoIPWarnMu.Unlock()
		return false
	}
	if blocked {
		a.Logger.Info("connection denied by GeoIP country policy", "client_ip", address.String(), "country", record.CountryCode)
	}
	return blocked
}

func (a *App) FilterGeoIPListener(listener net.Listener) net.Listener {
	if !a.geoIPSettings().Enabled || a.geoIPService == nil {
		return listener
	}
	return geoip.NewFilterListener(listener, a.GeoIPBlocked)
}

func (a *App) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.isTorRequest(r) || a.isI2PRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		address, err := netip.ParseAddr(a.clientIP(r))
		if err == nil && !a.isIPAllowlisted(address) && a.GeoIPBlocked(address) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "COUNTRY_BLOCKED", "message": "This request is not available from your location."})
				return
			}
			a.writePage(w, r, http.StatusForbidden, "Access restricted", "This request is not available from your location.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) customDomainMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.isTorRequest(r) || a.isI2PRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		host := customDomainHost(r.Host)
		if host == "" || a.isOwnOriginHost(r, host) || host == "localhost" || net.ParseIP(host) != nil {
			next.ServeHTTP(w, r)
			return
		}
		domain, err := a.cachedCustomDomain(r.Context(), host)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if domain.Status != "active" || domain.VerificationStatus != "verified" {
			a.writePage(w, r, http.StatusServiceUnavailable, "Domain is "+domain.Status, domain.Domain+" is not currently available.", nil)
			return
		}
		forwardedHTTPS := a.isTrustedPeer(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		if a.configSnapshot().Server.Features.CustomDomains.RequireSSL && r.TLS == nil && !forwardedHTTPS {
			target := *r.URL
			target.Scheme, target.Host = "https", httpsRedirectHost(r.Host, a.configSnapshot().Server.HTTPSPort)
			http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
			return
		}
		var prefix string
		switch domain.OwnerType {
		case "user":
			user, err := a.Store.UserByID(r.Context(), domain.OwnerID)
			if err != nil || user.Suspended {
				http.NotFound(w, r)
				return
			}
			if _, err := a.Store.PublicUserProfileByUsername(r.Context(), user.Username); err != nil {
				http.NotFound(w, r)
				return
			}
			prefix = "/users/" + url.PathEscape(user.Username)
		case "org":
			org, err := a.Store.OrganizationByID(r.Context(), domain.OwnerID)
			if err != nil || org.Visibility != "public" {
				http.NotFound(w, r)
				return
			}
			prefix = "/orgs/" + url.PathEscape(org.Slug)
		default:
			http.NotFound(w, r)
			return
		}
		cloned := r.Clone(r.Context())
		cloned.URL = new(url.URL)
		*cloned.URL = *r.URL
		cloned.URL.Path = prefix + "/" + strings.TrimLeft(r.URL.Path, "/")
		if r.URL.Path == "/" {
			cloned.URL.Path = prefix
		}
		next.ServeHTTP(w, cloned)
	})
}

func httpsRedirectHost(host string, port int) string {
	hostname := host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsed
	}
	if port <= 0 {
		port = 443
	}
	if port == 443 {
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]"
		}
		return hostname
	}
	return net.JoinHostPort(hostname, fmt.Sprint(port))
}

func (a *App) routes() chi.Router {
	r := chi.NewRouter()
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		a.renderErrorPage(w, r, http.StatusNotFound, "Page not found", "The requested page could not be found.")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		if isMCPRoute(r.URL.Path, a.configSnapshot().Server.APIVersion) {
			a.mcp(w, r)
			return
		}
		a.renderErrorPage(w, r, http.StatusMethodNotAllowed, "Method not allowed", "This method is not allowed for the requested page.")
	})
	if a.configSnapshot().Server.Metrics.Enabled {
		r.Use(a.metricsState.instrument)
	}
	r.Use(redirectAPITrailingSlash)
	debugEndpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.configSnapshot().Server.DebugEnabled {
			http.NotFound(w, r)
			return
		}
		a.debugHandler(w, r)
	})
	for _, endpoint := range []string{
		"/debug/pprof", "/debug/pprof/allocs", "/debug/pprof/block", "/debug/pprof/cmdline",
		"/debug/pprof/goroutine", "/debug/pprof/heap", "/debug/pprof/mutex", "/debug/pprof/profile",
		"/debug/pprof/symbol", "/debug/pprof/threadcreate", "/debug/pprof/trace",
	} {
		r.Method(http.MethodGet, endpoint, debugEndpoint)
	}
	r.Method(http.MethodPost, "/debug/pprof/symbol", debugEndpoint)
	r.Get("/locales/{lang}.json", i18n.LocaleHandler)
	r.Get("/", a.home)
	r.Get("/manifest.json", a.manifestHandler)
	r.Head("/manifest.json", a.manifestHandler)
	r.Get("/sw.js", a.serviceWorkerHandler)
	r.Head("/sw.js", a.serviceWorkerHandler)
	r.Get("/groups", a.groupList)
	r.Get("/groups/{group}", a.groupPage)
	r.Post("/groups/{group}/subscribe", a.subscribeGroupPage)
	r.Get("/groups/{group}/queue", a.groupModerationPage)
	r.Post("/groups/{group}/queue", a.groupModerationPage)
	r.Get("/groups/{group}/moderation/{id}/{decision}", a.groupEmailModeration)
	r.Get("/groups/{group}/articles", a.articleListPage)
	r.Get("/articles/{messageID}", a.articlePage)
	r.Get("/orgs", a.organizationsPage)
	r.Get("/orgs/create", a.organizationCreatePage)
	r.Post("/orgs/create", a.organizationCreatePage)
	r.Get("/orgs/{slug}", a.organizationPage)
	r.Get("/orgs/{slug}/settings", a.organizationSettingsPage)
	r.Post("/orgs/{slug}/settings", a.organizationSettingsPage)
	r.Get("/orgs/{slug}/email", a.organizationEmailPage)
	r.Post("/orgs/{slug}/email", a.organizationEmailPage)
	r.Post("/orgs/{slug}/email/preferences", a.organizationEmailPage)
	r.Get("/orgs/{slug}/email/verify/{token}", a.organizationEmailVerifyPage)
	r.Post("/orgs/{slug}/email/verify/{token}", a.organizationEmailVerifyPage)
	r.Post("/orgs/{slug}/transfer", a.organizationTransferPage)
	r.Get("/orgs/{slug}/members", a.organizationMembersPage)
	r.Post("/orgs/{slug}/members", a.organizationMembersPage)
	r.Post("/orgs/{slug}/members/leave", a.organizationLeavePage)
	r.Get("/orgs/{slug}/members/invite", a.organizationInvitePage)
	r.Post("/orgs/{slug}/members/invite", a.organizationInvitePage)
	r.Get("/orgs/{slug}/security/audit/export", a.organizationAuditExportPage)
	r.Post("/orgs/{slug}/security/audit/export", a.organizationAuditExportPage)
	r.Get("/orgs/{slug}/security/audit/export/{id}", a.organizationAuditExportDownloadPage)
	r.Get("/orgs/{slug}/security/sessions", a.organizationSessionsPage)
	r.Get("/orgs/invite/accept/{token}", a.organizationInviteAcceptPage)
	r.Post("/orgs/invite/accept/{token}", a.organizationInviteAcceptPage)
	r.Get("/orgs/{slug}/tokens", a.organizationTokensPage)
	r.Post("/orgs/{slug}/tokens", a.organizationTokensPage)
	r.Post("/orgs/{slug}/tokens/{tokenID}/rotate", a.rotateOrganizationTokenPage)
	r.Post("/orgs/{slug}/members/{userID}/role", a.organizationMemberAction)
	r.Post("/orgs/{slug}/members/{userID}/remove", a.organizationMemberAction)
	r.Post("/orgs/{slug}/delete", a.organizationDeletePage)
	r.Get("/users/domains", a.userDomainsPage)
	r.Get("/users/domains/add", a.userDomainsPage)
	r.Post("/users/domains/add", a.userDomainsPage)
	r.Get("/users/domains/{domain}", a.userDomainDetailPage)
	r.Get("/users/domains/{domain}/dns", a.userDomainDetailPage)
	r.Get("/users/domains/{domain}/ssl", a.userDomainDetailPage)
	r.Post("/users/domains/{domain}/verify", a.userDomainDetailPage)
	r.Get("/users/domains/{domain}/delete", a.userDomainDetailPage)
	r.Post("/users/domains/{domain}/delete", a.userDomainDetailPage)
	r.Post("/users/domains/{domain}/ssl", a.userDomainDetailPage)
	r.Get("/orgs/{slug}/domains", a.orgDomainsPage)
	r.Get("/orgs/{slug}/domains/add", a.orgDomainsPage)
	r.Post("/orgs/{slug}/domains/add", a.orgDomainsPage)
	r.Get("/orgs/{slug}/domains/{domain}", a.orgDomainDetailPage)
	r.Get("/orgs/{slug}/domains/{domain}/dns", a.orgDomainDetailPage)
	r.Get("/orgs/{slug}/domains/{domain}/ssl", a.orgDomainDetailPage)
	r.Post("/orgs/{slug}/domains/{domain}/verify", a.orgDomainDetailPage)
	r.Get("/orgs/{slug}/domains/{domain}/delete", a.orgDomainDetailPage)
	r.Post("/orgs/{slug}/domains/{domain}/delete", a.orgDomainDetailPage)
	r.Post("/orgs/{slug}/domains/{domain}/ssl", a.orgDomainDetailPage)
	orgInviteURL := "/server/" + a.configSnapshot().Server.AdminPath + "/orgs/invites"
	r.Get(orgInviteURL, a.organizationCreationInvitePage)
	r.Post(orgInviteURL, a.organizationCreationInvitePage)
	r.Get("/server/healthz", a.health)
	if a.configSnapshot().Healthz.Root.Enabled {
		r.Get("/healthz", a.health)
	}
	r.Get("/server/metrics/prometheus", a.metrics)
	r.Get("/server/metrics/grafana", a.metrics)
	r.Get("/server/metrics/loki", a.metrics)
	r.Get("/metrics", a.metrics)
	r.Get("/metrics/{service}", a.metrics)
	r.Get("/server/metrics", a.metrics)
	r.Get("/server/metrics/{service}", a.metrics)
	r.Get("/api/metrics", a.metrics)
	r.Get("/api/metrics/{service}", a.metrics)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/metrics", a.metrics)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/metrics/{service}", a.metrics)
	r.Get("/server/preferences", a.preferencesPage)
	r.Post("/server/preferences", a.preferencesPage)
	r.Post("/server/consent", a.cookieConsentAction)
	r.Post("/server/announcements/dismiss", a.dismissAnnouncement)
	r.Get("/server/preferences/sync", a.preferencesSyncPage)
	r.Post("/server/preferences/sync", a.preferencesSyncPage)
	r.Get("/server/preferences/sync/import", a.preferencesImport)
	r.Get("/server/tracking.js", a.trackingScriptHandler)
	r.Get("/robots.txt", a.robots)
	r.Head("/robots.txt", a.robots)
	r.Get("/.well-known/security.txt", a.serveSecurityTxt)
	r.Head("/.well-known/security.txt", a.serveSecurityTxt)
	r.Get("/.well-known/pgp-key.asc", a.serveSecurityPGPKey)
	r.Head("/.well-known/pgp-key.asc", a.serveSecurityPGPKey)
	if a.configSnapshot().Users.Enabled {
		r.Get("/.well-known/change-password", a.wellKnownChangePassword)
		r.Head("/.well-known/change-password", a.wellKnownChangePassword)
		r.Get("/server/auth/activate/{token}", a.userAccountActivation)
		r.Post("/server/auth/activate/{token}", a.userAccountActivation)
	}
	r.Get("/.well-known/llms.txt", a.serveLLMSTxt)
	r.Head("/.well-known/llms.txt", a.serveLLMSTxt)
	r.Get("/llms.txt", a.serveLLMSTxt)
	r.Head("/llms.txt", a.serveLLMSTxt)
	r.Get("/sitemap.xml", a.sitemap)
	r.Get("/sitemap-{sitemapPage}.xml", a.sitemap)
	r.Get("/feed.xml", a.atomFeed)
	r.Head("/feed.xml", a.atomFeed)
	r.Get("/rss.xml", a.rssFeed)
	r.Head("/rss.xml", a.rssFeed)
	r.Get("/groups/{group}/feed.xml", a.groupAtomFeed)
	r.Head("/groups/{group}/feed.xml", a.groupAtomFeed)
	r.Get("/groups/{group}/rss.xml", a.groupRSSFeed)
	r.Head("/groups/{group}/rss.xml", a.groupRSSFeed)
	r.Get("/server/about", a.about)
	r.Get("/server/help", a.help)
	r.Get("/server/help/mcp", a.mcpHelp)
	r.Get("/server/security", a.publicSecurityPage)
	r.Get("/server/security/policy", a.publicSecurityPage)
	r.Get("/server/security/thanks", a.publicSecurityPage)
	r.Get("/server/security/report/{tracking_id}", a.securityReportStatusPage)
	r.Get("/server/contact", a.securityContactPage)
	r.Post("/server/contact", a.securityContactPage)
	r.Get("/server/privacy", a.privacy)
	r.Get("/server/dpo", a.dpoPage)
	r.Get("/server/terms", a.terms)
	r.Get("/server/docs/swagger", a.swaggerUI)
	r.Get("/server/docs/graphql", a.graphQLUI)
	r.Get("/static/css/swagger-theme.css", a.generatedThemeCSS)
	r.Get("/static/css/graphql-theme.css", a.generatedThemeCSS)
	r.Get("/static/css/runtime.css", a.generatedRuntimeCSS)
	r.Get("/static/*", a.swaggerStatic)
	r.Get("/server/auth/login", a.userLogin)
	r.Post("/server/auth/login", a.userLogin)
	r.Get("/server/auth/2fa", a.authTwoFactor)
	r.Post("/server/auth/2fa", a.authTwoFactor)
	r.Post("/server/auth/recovery/use", a.authRecoveryUse)
	r.Post("/server/auth/logout", a.sessionLogout)
	r.Get("/server/auth/password/change-required", a.forcedAdminPasswordChange)
	r.Post("/server/auth/password/change-required", a.forcedAdminPasswordChange)
	externalAuth := a.configSnapshot().Server.Auth
	if hasEnabledLDAPProvider(externalAuth.LDAP) {
		r.Get("/server/auth/ldap", a.externalLDAPChooser)
		r.Get("/server/auth/ldap/{provider}", a.externalLDAPLogin)
		r.Post("/server/auth/ldap/{provider}", a.externalLDAPLogin)
	}
	if hasEnabledOIDCProvider(externalAuth.OIDC) {
		r.Get("/server/auth/oidc/{provider}", a.oidcLogin)
		r.Get("/server/auth/oidc/{provider}/callback", a.oidcLogin)
	}
	r.Get("/server/auth/register", a.userRegister)
	r.Post("/server/auth/register", a.userRegister)
	r.Get("/server/auth/verify/{token}", a.userVerifyEmail)
	r.Post("/server/auth/verify/{token}", a.userVerifyEmail)
	r.Get("/server/auth/subscriptions/confirm/{token}", a.confirmSubscriptionPage)
	r.Post("/server/auth/subscriptions/confirm/{token}", a.confirmSubscriptionPage)
	r.Get("/server/auth/password/forgot", a.userPasswordForgot)
	r.Post("/server/auth/password/forgot", a.userPasswordForgot)
	r.Get("/server/auth/username/forgot", a.userUsernameForgot)
	r.Post("/server/auth/username/forgot", a.userUsernameForgot)
	r.Get("/server/auth/password/reset/{token}", a.userResetPassword)
	r.Post("/server/auth/password/reset/{token}", a.userResetPassword)
	r.Get("/server/auth/invite/user/{token}", a.userInvite)
	r.Post("/server/auth/invite/user/{token}", a.userInvite)
	r.Get("/server/auth/invite/server/{token}", a.adminInviteAcceptancePage)
	r.Post("/server/auth/invite/server/{token}", a.adminInviteAcceptancePage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/users", a.adminUsers)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/users", a.adminUsers)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/roles", a.adminRolesPage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/roles", a.adminRolesPage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/info", a.adminServerInfoPage)
	adminBase := "/server/" + a.configSnapshot().Server.AdminPath
	r.Get(adminBase+"/metrics", a.adminMetricsPage)
	r.Post(adminBase+"/metrics", a.adminMetricsPage)
	r.Get(adminBase+"/url", a.adminURLSettingsPage)
	r.Post(adminBase+"/url", a.adminURLSettingsPage)
	adminTrackingPath := adminBase + "/tracking"
	r.Get(adminTrackingPath, a.adminTrackingPage)
	r.Post(adminTrackingPath, a.adminTrackingPage)
	r.Post(adminTrackingPath+"/test", a.adminTrackingTest)
	r.Get(adminBase+"/announcements", a.adminAnnouncementsPage)
	r.Post(adminBase+"/announcements", a.adminAnnouncementsPage)
	r.Post(adminBase+"/restart", a.adminServerRestartPage)
	r.Get(adminBase+"/setup", a.setupPage)
	r.Post(adminBase+"/setup", a.setupPage)
	r.Post(adminBase+"/setup/recovery", a.setupPage)
	for _, step := range []string{"account", "config", "security", "services", "complete"} {
		r.Post(adminBase+"/setup/"+step, a.setupPage)
	}
	r.Post(adminBase+"/setup/token", a.setupPage)
	r.Post(adminBase+"/setup/totp/setup", a.setupPage)
	r.Post(adminBase+"/setup/totp/verify", a.setupPage)
	r.Post(adminBase+"/setup/totp/recovery-keys/ack", a.setupPage)
	if a.configSnapshot().Users.Enabled {
		r.Get(adminBase+"/users/invites", a.adminUserInvitesPage)
		r.Post(adminBase+"/users/invites", a.adminUserInvitesPage)
		r.Post(adminBase+"/users/invites/{id}/revoke", a.adminUserInvitesPage)
		r.Get(adminBase+"/users/roles", a.adminRolesPage)
		r.Post(adminBase+"/users/roles", a.adminRolesPage)
		r.Get(adminBase+"/users/roles/{id}", a.adminRoleDetailPage)
		r.Post(adminBase+"/users/roles/{id}", a.adminRoleDetailPage)
		r.Post(adminBase+"/users/roles/{id}/delete", a.adminRoleDeletePage)
	}
	r.Get(adminBase+"/admins", a.adminAccountsPage)
	r.Post(adminBase+"/admins/manage", a.adminAccountsManagePage)
	r.Post(adminBase+"/admins/{username}/delete", a.adminLifecycleDeletePage)
	r.Get(adminBase+"/admins/invite", a.adminInvitePage)
	r.Post(adminBase+"/admins/invite", a.adminInvitePage)
	r.Post(adminBase+"/admins/invites/{id}/revoke", a.adminInvitePage)
	r.Get(adminBase+"/nodes", a.clusterNodesPage)
	r.Get(adminBase+"/nodes/add", a.clusterAddNodePage)
	r.Post(adminBase+"/nodes/add", a.clusterAddNodePage)
	r.Post(adminBase+"/nodes/add/join", a.clusterAddNodePage)
	r.Get(adminBase+"/nodes/remove", a.clusterRemoveNodePage)
	r.Post(adminBase+"/nodes/remove", a.clusterRemoveNodePage)
	r.Get(adminBase+"/nodes/settings", a.clusterNodeSettingsPage)
	r.Post(adminBase+"/nodes/settings", a.clusterNodeSettingsPage)
	r.Get(adminBase+"/nodes/{node}", a.clusterNodePage)
	r.Get(adminBase+"/network", a.adminNetworkPage)
	r.Post(adminBase+"/network", a.adminNetworkPage)
	r.Get(adminBase+"/maintenance", a.adminMaintenancePage)
	adminAPIBase := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath
	r.Get(adminAPIBase+"/metrics", a.adminMetricsAPI)
	r.Patch(adminAPIBase+"/metrics", a.adminMetricsAPI)
	adminRolesAPIPath := adminAPIBase + "/roles"
	r.Get(adminRolesAPIPath, a.adminRolesAPI)
	r.Post(adminRolesAPIPath, a.adminRolesAPI)
	r.Get(adminRolesAPIPath+"/{id}", a.adminRolesAPI)
	r.Patch(adminRolesAPIPath+"/{id}", a.adminRolesAPI)
	r.Delete(adminRolesAPIPath+"/{id}", a.adminRolesAPI)
	setupAPIBase := adminAPIBase + "/setup"
	r.Get(setupAPIBase, a.setupAPI)
	r.Post(setupAPIBase+"/verify", a.setupAPI)
	r.Post(setupAPIBase+"/recovery", a.setupAPI)
	r.Post(setupAPIBase+"/account", a.setupAPI)
	r.Post(setupAPIBase+"/token", a.setupAPI)
	r.Post(setupAPIBase+"/config", a.setupAPI)
	r.Post(setupAPIBase+"/security", a.setupAPI)
	r.Post(setupAPIBase+"/totp/setup", a.setupAPI)
	r.Post(setupAPIBase+"/totp/verify", a.setupAPI)
	r.Post(setupAPIBase+"/totp/recovery-keys/ack", a.setupAPI)
	r.Post(setupAPIBase+"/services", a.setupAPI)
	r.Post(setupAPIBase+"/complete", a.setupAPI)
	r.Get(adminAPIBase+"/users", a.adminUsersAPI)
	if a.configSnapshot().Users.Enabled {
		r.Post(adminAPIBase+"/users", a.adminCreateUserActivationAPI)
		userInvitesAPIPath := adminAPIBase + "/users/invites"
		r.Get(userInvitesAPIPath, a.adminUserInvitesAPI)
		r.Post(userInvitesAPIPath, a.adminUserInvitesAPI)
		r.Get(userInvitesAPIPath+"/{id}", a.adminUserInvitesAPI)
		r.Delete(userInvitesAPIPath+"/{id}", a.adminUserInvitesAPI)
	}
	r.Get(adminAPIBase+"/moderation/users", a.adminUsersAPI)
	r.Get(adminBase+"/moderation/users", a.adminModerationUsersPage)
	r.Get(adminBase+"/moderation/users/{id}", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}/disable", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}/enable", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}/sessions/revoke", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}/password-reset", a.adminModerationUserPage)
	r.Post(adminBase+"/moderation/users/{id}/2fa/disable", a.adminModerationUserMFAActionPage)
	r.Get(adminAPIBase+"/moderation/users/{id}", a.adminModerationUserAPI)
	r.Delete(adminAPIBase+"/moderation/users/{id}", a.adminModerationUserAPI)
	r.Put(adminAPIBase+"/moderation/users/{id}/role", a.adminModerationUserRoleAPI)
	r.Post(adminAPIBase+"/moderation/users/{id}/disable", a.adminModerationUserStateAPI)
	r.Post(adminAPIBase+"/moderation/users/{id}/enable", a.adminModerationUserStateAPI)
	r.Post(adminAPIBase+"/moderation/users/{id}/sessions/revoke", a.adminModerationUserSessionsRevokeAPI)
	r.Post(adminAPIBase+"/moderation/users/{id}/password-reset", a.adminModerationUserPasswordResetAPI)
	r.Post(adminAPIBase+"/moderation/users/{id}/2fa/disable", a.adminModerationUserMFAAPI)
	r.Get(adminBase+"/security/reports", a.adminSecurityReportsPage)
	r.Get(adminBase+"/security/reports/{tracking_id}", a.adminSecurityReportsPage)
	r.Post(adminBase+"/security/reports/{tracking_id}", a.adminSecurityReportsPage)
	r.Get(adminBase+"/security", a.adminSecurityOverviewPage)
	r.Post(adminBase+"/security/token/regenerate", a.adminOperatorTokenRegeneratePage)
	r.Get(adminBase+"/security/encryption", a.adminEncryptionPage)
	r.Post(adminBase+"/security/secrets/{name}/rotate", a.adminSecretRotationAction)
	r.Get(adminBase+"/reports", a.adminReportsPage)
	r.Get(adminBase+"/reports/{type}", a.adminReportsPage)
	r.Get(adminBase+"/security/keypair", a.adminSecurityPGPPage)
	r.Get(adminBase+"/security/keypair/public", a.adminSecurityPGPPage)
	r.Head(adminBase+"/security/keypair/public", a.adminSecurityPGPPage)
	for _, action := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
		r.Post(adminBase+"/security/keypair/"+action, a.adminSecurityPGPAction)
	}
	for _, disclosurePage := range []string{"policy", "thanks"} {
		r.Get(adminBase+"/security/"+disclosurePage, a.adminSecurityDisclosurePage)
		r.Post(adminBase+"/security/"+disclosurePage, a.adminSecurityDisclosurePage)
	}
	r.Post(adminBase+"/security/policy/reset", a.adminSecurityPolicyResetPage)
	r.Get(adminBase+"/web", a.adminWebPage)
	r.Post(adminBase+"/web", a.adminWebPage)
	for _, webView := range []string{"robots", "security", "well-known"} {
		r.Get(adminBase+"/web/"+webView, a.adminWebPage)
		r.Post(adminBase+"/web/"+webView, a.adminWebPage)
	}
	adminPreferencesPath := adminBase + "/{admin_username}/preferences"
	r.Get(adminPreferencesPath, a.adminPreferencesPage)
	r.Post(adminPreferencesPath, a.adminPreferencesPage)
	adminNotificationsPath := adminBase + "/{admin_username}/notifications"
	r.Get(adminNotificationsPath, a.adminNotificationCenterPage)
	r.Get(adminNotificationsPath+"/ws", a.adminNotificationWebSocket)
	r.Post(adminNotificationsPath+"/{notification_id}/read", a.adminNotificationActionPage)
	r.Post(adminNotificationsPath+"/read-all", a.adminNotificationActionPage)
	r.Post(adminNotificationsPath+"/clear", a.adminNotificationActionPage)
	r.Get(adminNotificationsPath+"/preferences", a.adminNotificationsPage)
	r.Post(adminNotificationsPath+"/preferences", a.adminNotificationsPage)
	adminSettingsPath := adminBase + "/settings"
	r.Get(adminSettingsPath, a.adminServerSettingsPage)
	r.Post(adminSettingsPath, a.adminServerSettingsPage)
	r.Get(adminSettingsPath+"/cache", a.adminCacheSettingsPage)
	r.Post(adminSettingsPath+"/cache", a.adminCacheSettingsPage)
	adminUpdatesPath := adminBase + "/updates"
	r.Get(adminUpdatesPath, a.adminUpdatesPage)
	r.Post(adminUpdatesPath, a.adminUpdatesPage)
	r.Post(adminUpdatesPath+"/check", a.adminUpdateActionPage)
	r.Post(adminUpdatesPath+"/apply", a.adminUpdateActionPage)
	r.Post(adminUpdatesPath+"/dismiss", a.adminUpdateActionPage)
	adminBrandingPath := adminBase + "/branding"
	r.Get(adminBrandingPath, a.adminBrandingPage)
	r.Post(adminBrandingPath, a.adminBrandingPage)
	adminSEOPath := adminBase + "/seo"
	r.Get(adminSEOPath, a.adminBrandingPage)
	r.Post(adminSEOPath, a.adminBrandingPage)
	r.Get(adminBase+"/footer", a.adminFooterPage)
	r.Post(adminBase+"/footer", a.adminFooterPage)
	adminHelpPagesPath := adminBase + "/pages/help"
	r.Get(adminHelpPagesPath, a.adminHelpPagesPage)
	r.Post(adminHelpPagesPath, a.adminHelpPagesPage)
	r.Get(adminBase+"/pages", a.adminPagesEditorPage)
	r.Get(adminBase+"/pages/{page}", a.adminPageContentPage)
	r.Post(adminBase+"/pages/{page}", a.adminPageContentAction)
	r.Post(adminBase+"/pages/{page}/delete", a.adminPageContentResetAction)
	adminSSLPath := adminBase + "/ssl"
	r.Get(adminSSLPath, a.adminSSLPage)
	r.Post(adminSSLPath, a.adminSSLPage)
	r.Post(adminSSLPath+"/dns-credentials", a.adminSSLDNSCredentialsPage)
	adminLogsPath := adminBase + "/logs"
	r.Get(adminBase+"/database", a.adminDatabaseSettingsPage)
	r.Post(adminBase+"/database", a.adminDatabaseSettingsPage)
	r.Post(adminBase+"/database/test", a.adminDatabaseConnectionTestPage)
	r.Get(adminLogsPath+"/settings", a.adminLogSettingsPage)
	r.Post(adminLogsPath+"/settings", a.adminLogSettingsPage)
	r.Get(adminLogsPath+"/security/fail2ban", a.adminLogFail2banPage)
	r.Get(adminLogsPath+"/security/fail2ban/download", a.adminLogFail2banDownload)
	r.Get(adminLogsPath+"/{type}/export", a.adminLogExportPage)
	r.Get(adminLogsPath, func(w http.ResponseWriter, r *http.Request) { a.adminLogsPage(w, r, a.LogDir) })
	r.Post(adminLogsPath, func(w http.ResponseWriter, r *http.Request) { a.adminLogsPage(w, r, a.LogDir) })
	r.Get(adminLogsPath+"/{type}", func(w http.ResponseWriter, r *http.Request) { a.adminLogsPage(w, r, a.LogDir) })
	r.Post(adminLogsPath+"/{type}/clear", func(w http.ResponseWriter, r *http.Request) { a.adminLogsPage(w, r, a.LogDir) })
	r.Get(adminLogsPath+"/{type}/download", func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := a.currentAdmin(r); !ok {
			http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
			return
		}
		a.downloadAdminLog(w, r, a.LogDir, chi.URLParam(r, "type"))
	})
	r.Get(adminLogsPath+"/download", func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := a.currentAdmin(r); !ok {
			http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
			return
		}
		a.downloadAdminLog(w, r, a.LogDir, r.URL.Query().Get("type"))
	})
	adminSecurityAllowlistPath := adminBase + "/security/allowlist"
	r.Get(adminSecurityAllowlistPath, a.adminAllowlistPage)
	r.Post(adminSecurityAllowlistPath, a.adminAllowlistPage)
	r.Post(adminSecurityAllowlistPath+"/check", a.adminAllowlistPage)
	r.Post(adminSecurityAllowlistPath+"/{id}/delete", a.adminAllowlistRemovePage)
	adminTokensPath := adminBase + "/security/tokens"
	r.Get(adminTokensPath, a.adminTokensPage)
	r.Post(adminTokensPath, a.adminTokensPage)
	r.Post(adminTokensPath+"/{id}/revoke", a.adminTokensPage)
	r.Post(adminTokensPath+"/{id}/rotate", a.adminTokensPage)
	adminAuthPath := adminBase + "/security/auth"
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if family == "oidc" {
			r.Get(adminAuthPath, a.AdminAuthenticationPage)
			r.Post(adminAuthPath, a.AdminAuthenticationPage)
		}
		r.Get(adminAuthPath+"/"+family, a.AdminAuthenticationPage)
		r.Get(adminAuthPath+"/"+family+"/{provider}", a.AdminAuthenticationPage)
		r.Post(adminAuthPath+"/"+family+"/{provider}", a.AdminAuthenticationPage)
		r.Get(adminAuthPath+"/"+family+"/new", a.AdminAuthenticationPage)
		r.Post(adminAuthPath+"/"+family+"/new", a.AdminAuthenticationPage)
		r.Post(adminAuthPath+"/"+family+"/{provider}/enabled", a.AdminAuthenticationPage)
		r.Post(adminAuthPath+"/"+family+"/{provider}/test", a.AdminAuthenticationPage)
		r.Post(adminAuthPath+"/"+family+"/{provider}/remove", a.AdminAuthenticationPage)
		if family == "saml" {
			r.Get(adminAuthPath+"/saml/{provider}/metadata", a.AdminAuthenticationPage)
			r.Post(adminAuthPath+"/saml/{provider}/certificate", a.AdminAuthenticationPage)
		}
	}
	r.Get(adminBase+"/network/tor", a.adminTorPage)
	r.Post(adminBase+"/network/tor", a.adminTorPage)
	r.Post(adminBase+"/network/tor/regenerate", a.adminTorActionPage)
	r.Post(adminBase+"/network/tor/vanity", a.adminTorActionPage)
	r.Post(adminBase+"/network/tor/vanity/cancel", a.adminTorActionPage)
	r.Post(adminBase+"/network/tor/vanity/apply", a.adminTorActionPage)
	r.Post(adminBase+"/network/tor/import", a.adminTorActionPage)
	r.Get(adminBase+"/network/i2p", a.adminI2PPage)
	r.Post(adminBase+"/network/i2p", a.adminI2PPage)
	adminFirewallPage := adminBase + "/security/firewall"
	r.Get(adminFirewallPage, a.adminIPBlocksPage)
	r.Post(adminFirewallPage, a.adminIPBlocksPage)
	r.Get(adminBase+"/security/settings", a.adminSecuritySettingsPage)
	r.Post(adminBase+"/security/settings", a.adminSecuritySettingsPage)
	adminAccountLocksPage := adminBase + "/security/locked-accounts"
	r.Get(adminAccountLocksPage, a.adminAccountLocksPage)
	for _, kind := range []string{"user", "admin"} {
		r.Post(adminAccountLocksPage+"/"+kind+"/{id}/unlock", a.adminAccountLockUnlockPage)
	}
	r.Get(adminBase+"/security/blocked-ips", a.adminIPBlocksPage)
	r.Post(adminBase+"/security/blocked-ips", a.adminIPBlocksPage)
	r.Post(adminBase+"/security/blocked-ips/expired/delete", a.adminIPBlockExpiredDeletePage)
	r.Get(adminBase+"/security/blocked-ips/{ip}", a.adminIPBlockDetailPage)
	r.Post(adminBase+"/security/blocked-ips/{ip}/delete", a.adminIPBlockDetailActionPage)
	r.Post(adminBase+"/security/blocked-ips/{ip}/extend", a.adminIPBlockDetailActionPage)
	r.Post(adminBase+"/security/blocked-ips/{ip}/permanent", a.adminIPBlockDetailActionPage)
	r.Post(adminBase+"/security/blocked-ips/bulk", a.adminIPBlockBulkPage)
	r.Get(adminBase+"/security/blocked-ips/export", a.adminIPBlockExportPage)
	adminBlocklistsPage := adminBase + "/network/blocklists"
	r.Get(adminBlocklistsPage, func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsPage(w, r, a.blocklists) })
	r.Post(adminBlocklistsPage, func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsPage(w, r, a.blocklists) })
	r.Post(adminBlocklistsPage+"/sources", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistSourcePage(w, r, a.blocklists) })
	r.Post(adminBlocklistsPage+"/sources/{id}", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistSourcePage(w, r, a.blocklists) })
	r.Post(adminBlocklistsPage+"/sources/{id}/remove", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistSourcePage(w, r, a.blocklists) })
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/security/ratelimit", a.adminRateLimitSettingsPage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/security/ratelimit", a.adminRateLimitSettingsPage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/network/geoip", a.adminGeoIPSettingsPage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/network/geoip", a.adminGeoIPSettingsPage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/network/geoip/update", a.adminGeoIPUpdatePage)
	adminPrivacyPath := adminBase + "/privacy"
	r.Get(adminPrivacyPath, a.adminPrivacyPage)
	r.Post(adminPrivacyPath, a.adminPrivacyPage)
	adminNotificationsPolicyPath := adminBase + "/notifications"
	r.Get(adminNotificationsPolicyPath, a.adminServerNotificationsPage)
	r.Post(adminNotificationsPolicyPath, a.adminServerNotificationsPage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/logs/audit", a.adminAuditLogPage)
	adminCompliancePage := "/server/" + a.configSnapshot().Server.AdminPath + "/compliance"
	r.Get(adminCompliancePage, a.adminCompliancePage)
	r.Post(adminCompliancePage+"/standards", a.adminCompliancePage)
	r.Post(adminCompliancePage+"/report", a.adminCompliancePage)
	r.Get(adminCompliancePage+"/breaches", a.adminCompliancePage)
	r.Post(adminCompliancePage+"/breaches", a.adminCompliancePage)
	r.Get(adminCompliancePage+"/breaches/{breach_id}", a.adminCompliancePage)
	r.Post(adminCompliancePage+"/breaches/{breach_id}", a.adminCompliancePage)
	r.Get(adminCompliancePage+"/breaches/{breach_id}/investigate", a.adminCompliancePage)
	r.Get(adminCompliancePage+"/breaches/{breach_id}/report", a.adminCompliancePage)
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		r.Post(adminCompliancePage+"/breaches/{breach_id}/"+action, a.adminCompliancePage)
	}
	adminBackupPath := "/server/" + a.configSnapshot().Server.AdminPath + "/backup"
	r.Get(adminBackupPath, a.adminBackupPage)
	r.Post(adminBackupPath, a.adminBackupPage)
	r.Post(adminBackupPath+"/restore", a.adminBackupRestorePageAction)
	r.Post(adminBackupPath+"/settings", a.adminBackupSettingsPageAction)
	r.Post(adminBackupPath+"/password", a.adminBackupPasswordPageAction)
	r.Post(adminBackupPath+"/password/remove", a.adminBackupPasswordRemovePageAction)
	r.Post(adminBackupPath+"/{id}/delete", a.adminBackupDeletePageAction)
	peerAdminPage := "/server/" + a.configSnapshot().Server.AdminPath + "/peers"
	r.Get(peerAdminPage, a.adminPeersPage)
	r.Post(peerAdminPage, a.adminPeersPage)
	peerControlAdminPage := "/server/" + a.configSnapshot().Server.AdminPath + "/peer-controls"
	r.Get(peerControlAdminPage, a.adminPeerControlsPage)
	r.Post(peerControlAdminPage, a.adminPeerControlsPage)
	groupAdminPage := "/server/" + a.configSnapshot().Server.AdminPath + "/groups"
	r.Get(groupAdminPage, a.adminGroupsPage)
	r.Post(groupAdminPage, a.adminGroupsPage)
	schedulerPagePath := "/server/" + a.configSnapshot().Server.AdminPath + "/scheduler"
	r.Get(schedulerPagePath, a.adminSchedulerPage)
	r.Get(schedulerPagePath+"/{id}", a.adminSchedulerPage)
	r.Post(schedulerPagePath+"/{id}", a.adminSchedulerPageAction)
	r.Post(schedulerPagePath+"/{id}/run", a.adminSchedulerPageAction)
	r.Post(schedulerPagePath+"/{id}/enable", a.adminSchedulerPageAction)
	r.Post(schedulerPagePath+"/{id}/disable", a.adminSchedulerPageAction)
	geoIPAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/network/geoip"
	r.Get(geoIPAPIPath, a.adminGeoIPSettingsAPI)
	r.Patch(geoIPAPIPath, a.adminGeoIPSettingsAPI)
	r.Post(geoIPAPIPath+"/update", a.adminGeoIPUpdateAPI)
	adminPrivacyAPIPath := adminAPIBase + "/privacy"
	r.Get(adminPrivacyAPIPath, a.adminPrivacyAPI)
	r.Patch(adminPrivacyAPIPath, a.adminPrivacyAPI)
	adminNotificationsPolicyAPIPath := adminAPIBase + "/notifications"
	r.Get(adminNotificationsPolicyAPIPath, a.adminServerNotificationsAPI)
	r.Patch(adminNotificationsPolicyAPIPath, a.adminServerNotificationsAPI)
	schedulerAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/scheduler"
	r.Get(schedulerAPIPath, a.adminSchedulerAPI)
	r.Get(schedulerAPIPath+"/{id}/history", a.adminSchedulerAPI)
	r.Get(schedulerAPIPath+"/{id}", a.adminSchedulerAPI)
	r.Patch(schedulerAPIPath+"/{id}", a.adminSchedulerAPI)
	r.Post(schedulerAPIPath+"/{id}/run", a.adminSchedulerAPI)
	r.Post(schedulerAPIPath+"/{id}/enable", a.adminSchedulerAPI)
	r.Post(schedulerAPIPath+"/{id}/disable", a.adminSchedulerAPI)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates", a.adminEmailTemplatePage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates", a.adminEmailTemplatePage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/{name}", a.adminEmailTemplatePage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/{name}", a.adminEmailTemplatePage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/{name}/reset", a.adminEmailTemplatePage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/{name}/preview", a.adminEmailTemplatePage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/{name}/test", a.adminEmailTemplateTestPageAction)
	domainAdminPage := "/server/" + a.configSnapshot().Server.AdminPath + "/domains"
	r.Get(domainAdminPage, a.adminDomainsPage)
	r.Get(domainAdminPage+"/{domain}", a.adminDomainsPage)
	r.Post(domainAdminPage+"/{domain}/suspend", a.adminDomainsPage)
	r.Post(domainAdminPage+"/{domain}/unsuspend", a.adminDomainsPage)
	r.Post(domainAdminPage+"/{domain}/delete", a.adminDomainsPage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/email", a.adminEmailSettingsPage)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/email", a.adminEmailSettingsPage)
	adminPasswordPagePath := "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile"
	r.Get(adminPasswordPagePath, a.adminPasswordPage)
	r.Post(adminPasswordPagePath, a.adminPasswordPage)
	r.Post(adminPasswordPagePath+"/password", a.adminPasswordPageAction)
	r.Post(adminPasswordPagePath+"/token", a.adminProfileTokenPageAction)
	r.Post(adminPasswordPagePath+"/token/existing", a.adminProfileTokenPageAction)
	adminSecurityPage := "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile/security"
	r.Get(adminSecurityPage, a.adminSecurityPage)
	r.Post(adminSecurityPage+"/sessions/{id}/revoke", a.adminSessionRevokePage)
	adminTOTPSetupPath := "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile/security/totp/setup"
	r.Get(adminTOTPSetupPath, a.totpSetup)
	r.Post(adminTOTPSetupPath, a.totpSetup)
	r.Get(adminTOTPSetupPath+"/qr", a.totpQR)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/{admin_username}/profile/security/totp/enable", a.totpEnable)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/{admin_username}/profile/security/recovery-keys/ack", a.totpRecoveryAck)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/{admin_username}/profile/security/totp/disable", a.totpDisable)
	r.Post("/server/"+a.configSnapshot().Server.AdminPath+"/{admin_username}/profile/security/totp/recovery-keys", a.totpRecoveryKeys)
	adminPasskeyPagePath := "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile/security/passkey/{id}"
	r.Post(adminPasskeyPagePath+"/rename", a.adminPasskeyAPI)
	r.Post(adminPasskeyPagePath+"/revoke", a.adminPasskeyAPI)
	r.Post(adminPasskeyPagePath+"/delete", a.adminPasskeyAPI)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/{admin_username}/profile/security/passkey/setup", a.adminPasskeyPage)
	r.Get("/server/auth/passkey", a.passkeyLoginPage)
	r.Post("/server/auth/passkey/verify", a.passkeyLoginVerify)
	if hasEnabledSAMLProvider(externalAuth.SAML) {
		r.Get("/server/auth/saml/{provider}/metadata", a.publicSAMLMetadata)
		r.Get("/server/auth/saml/{provider}", a.samlLogin)
		r.Post("/server/auth/saml/{provider}/acs", a.samlLogin)
		r.Get("/server/auth/saml/{provider}/slo", a.samlSLO)
		r.Get("/server/auth/saml/{provider}/slo/callback", a.samlSLOCallback)
		r.Post("/server/auth/saml/{provider}/slo/callback", a.samlSLOCallback)
	}
	if hasEnabledOIDCProvider(externalAuth.OIDC) || hasEnabledLDAPProvider(externalAuth.LDAP) || hasEnabledSAMLProvider(externalAuth.SAML) {
		r.Get("/server/auth/external/username", a.externalUsername)
		r.Post("/server/auth/external/username", a.externalUsername)
	}
	r.Get("/users", a.userDashboard)
	r.Get("/users/", a.userDashboard)
	r.Get("/users/search", a.publicUserSearch)
	r.Get("/users/{username}", a.publicUserProfile)
	r.Get("/users/profile", a.userProfile)
	r.Post("/users/profile", a.userProfile)
	r.Get("/users/settings", a.userAccountSettingsPage)
	r.Post("/users/settings", a.userAccountSettingsPage)
	r.Get("/users/subscriptions", a.userSubscriptionsPage)
	r.Post("/users/subscriptions", a.userSubscriptionsPage)
	r.Get("/users/unsubscribe/{token}", a.oneClickUnsubscribe)
	r.Post("/users/unsubscribe/{token}", a.oneClickUnsubscribe)
	r.Get("/users/settings/privacy", a.userPrivacySettingsPage)
	r.Post("/users/settings/privacy", a.userPrivacySettingsPage)
	r.Get("/users/consents", a.userConsentPage)
	r.Post("/users/consents", a.userConsentPage)
	r.Get("/users/data/export", a.userDataExportPage)
	r.Post("/users/data/export", a.userDataExportPage)
	r.Post("/users/data/delete", a.userDataExportPage)
	r.Get("/users/data/export/{id}", a.userDataExportDownload)
	r.Get("/users/data/requests/{request_id}", a.userDataRequestStatus)
	r.Get("/users/data/requests/{request_id}/status", a.userDataStatusCapabilityPage)
	r.Post("/users/data/requests/{request_id}/status", a.userDataStatusCapabilityPage)
	r.Post("/users/data/delete/{request_id}/cancel", a.userDataDeleteCancel)
	r.Get("/users/notifications", a.userNotificationCenterPage)
	r.Get("/users/notifications/ws", a.userNotificationWebSocket)
	r.Post("/users/notifications/{notification_id}/read", a.userNotificationActionPage)
	r.Post("/users/notifications/read-all", a.userNotificationActionPage)
	r.Post("/users/notifications/clear", a.userNotificationActionPage)
	r.Get("/users/settings/notifications", a.userNotificationSettingsPage)
	r.Post("/users/settings/notifications", a.userNotificationSettingsPage)
	r.Get("/users/settings/appearance", a.userAppearanceSettingsPage)
	r.Post("/users/settings/appearance", a.userAppearanceSettingsPage)
	r.Get("/users/security/password", a.userPassword)
	r.Post("/users/security/password", a.userPassword)
	r.Get("/users/security", a.userSecurityPage)
	r.Get("/users/security/recovery", a.userRecoveryPage)
	r.Get("/users/security/2fa", a.userTOTPSetup)
	r.Post("/users/security/2fa", a.userTOTPSetup)
	r.Post("/users/security/2fa/enable", a.userTOTPEnable)
	r.Post("/users/security/2fa/disable", a.userTOTPDisable)
	r.Post("/users/security/recovery/regenerate", a.userRecoveryRegenerate)
	r.Post("/users/security/recovery-keys/ack", a.userSecurityRecoveryAck)
	r.Get("/users/security/passkeys", a.userPasskeysPage)
	r.Post("/users/security/passkeys/{passkey_id}/rename", a.userPasskeyPageAction)
	r.Post("/users/security/passkeys/{passkey_id}/revoke", a.userPasskeyPageAction)
	r.Get("/users/settings/email", a.userEmailSettings)
	for _, action := range []string{"account", "notification", "notification/remove", "use-account"} {
		r.Post("/users/settings/email/"+action, a.userEmailSettingsAction)
	}
	r.Get("/users/sessions", a.userSessions)
	r.Post("/users/sessions", a.userSessions)
	r.Get("/users/tokens", a.userTokens)
	r.Post("/users/tokens", a.userTokens)
	r.Post("/users/tokens/{id}/rotate", a.rotateUserTokenPage)
	r.Post("/users/tokens/{id}/delete", a.deleteUserTokenPage)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath, a.adminOrUser)
	r.Get("/server/"+a.configSnapshot().Server.AdminPath+"/", a.adminOrUser)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion, a.apiRoot)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/about", a.aboutJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/dpo", a.dpoJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/help", a.helpJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/help/mcp", a.mcpHelpJSON)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/mcp", a.mcp)
	r.Post("/api/mcp", a.mcp)
	r.Post("/mcp", a.mcp)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/login", a.loginFormAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/register", a.registrationFormAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/logout", a.userLogoutAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/password/change-required", a.forcedAdminPasswordChangeAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/refresh", a.authRefreshAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/register", a.userRegisterAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/password/forgot", a.userPasswordForgotAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/activate/{token}", a.userActivationAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/activate/{token}", a.userActivationAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/invite/user/{token}", a.userInviteAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/invite/user/{token}", a.userInviteAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/password/reset", a.userPasswordResetAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/verify", a.userEmailVerificationAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/username/forgot", a.userUsernameForgotAPI)
	if hasEnabledLDAPProvider(externalAuth.LDAP) {
		r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/ldap", a.externalLDAPAPI)
		r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/ldap/{provider}", a.externalLDAPAPI)
	}
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/invite/server/{token}", a.adminInviteTokenAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/invite/server/{token}", a.adminInviteTokenAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/healthz", a.healthJSON)
	r.Get(adminAPIBase+"/settings", a.adminServerSettingsAPI)
	r.Patch(adminAPIBase+"/settings", a.adminServerSettingsAPI)
	r.Put(adminAPIBase+"/settings/database", a.adminDatabaseSettingsAPI)
	r.Post(adminAPIBase+"/settings/database/test", a.adminDatabaseSettingsAPI)
	r.Get(adminAPIBase+"/settings/cache", a.adminCacheSettingsAPI)
	r.Patch(adminAPIBase+"/settings/cache", a.adminCacheSettingsAPI)
	r.Get(adminAPIBase+"/network", a.adminNetworkAPI)
	r.Patch(adminAPIBase+"/network", a.adminNetworkAPI)
	r.Get(adminAPIBase+"/url/settings", a.adminURLSettingsAPI)
	r.Patch(adminAPIBase+"/url/settings", a.adminURLSettingsAPI)
	r.Get(adminAPIBase+"/status", a.clientServerStatusAPI)
	r.Get(adminAPIBase+"/stats", a.adminServerStatsAPI)
	r.Post(adminAPIBase+"/restart", a.adminServerRestartAPI)
	r.Get(adminAPIBase+"/admins/count", a.adminAdminCountAPI)
	r.Post(adminAPIBase+"/admins/invite", a.adminInviteCreateAPI)
	r.Get(adminAPIBase+"/admins/invites", a.adminInvitesListAPI)
	r.Delete(adminAPIBase+"/admins/invites/{id}", a.adminInviteRevokeAPI)
	r.Delete(adminAPIBase+"/admins/{username}", a.adminLifecycleAPI)
	r.Post(adminAPIBase+"/admins/{username}/disable", a.adminLifecycleAPI)
	r.Post(adminAPIBase+"/admins/{username}/enable", a.adminLifecycleAPI)
	r.Get(adminAPIBase+"/nodes", a.clusterNodesAPI)
	r.Put(adminAPIBase+"/nodes/api-key", a.clusterAPIKeyAPI)
	r.Delete(adminAPIBase+"/nodes/api-key", a.clusterAPIKeyAPI)
	r.Post(adminAPIBase+"/nodes/tokens", a.clusterJoinTokenAPI)
	r.Post(adminAPIBase+"/nodes/join", a.clusterJoinAPI)
	r.Post(adminAPIBase+"/nodes/leave", a.clusterNodeLeaveAPI)
	r.Get(adminAPIBase+"/nodes/settings", a.clusterNodeSettingsAPI)
	r.Patch(adminAPIBase+"/nodes/settings", a.clusterNodeSettingsAPI)
	r.Get(adminAPIBase+"/nodes/{node}", a.clusterNodeAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/cluster/identity", a.clusterIdentityAPI)
	r.Get(adminAPIBase+"/compliance", a.complianceStatusAPI)
	r.Get(adminAPIBase+"/compliance/standards", a.complianceStandardsAPI)
	r.Patch(adminAPIBase+"/compliance/standards", a.complianceStandardsAPI)
	r.Post(adminAPIBase+"/compliance/report", a.complianceReportAPI)
	r.Get(adminAPIBase+"/compliance/report/{report_id}", a.complianceReportAPI)
	r.Get(adminBase+"/compliance/report/{report_id}", a.adminComplianceReportDownload)
	r.Get(adminAPIBase+"/compliance/audit", a.complianceAuditAPI)
	r.Get(adminAPIBase+"/compliance/breaches", a.securityBreachesAPI)
	r.Post(adminAPIBase+"/compliance/breaches", a.securityBreachesAPI)
	r.Get(adminAPIBase+"/compliance/breaches/{breach_id}", a.securityBreachesAPI)
	r.Patch(adminAPIBase+"/compliance/breaches/{breach_id}", a.securityBreachesAPI)
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		r.Post(adminAPIBase+"/compliance/breaches/{breach_id}/"+action, a.securityBreachesAPI)
	}
	for _, view := range []string{"affected", "timeline", "report"} {
		r.Get(adminAPIBase+"/compliance/breaches/{breach_id}/"+view, a.securityBreachReadAPI(view))
	}
	r.Get(adminAPIBase+"/announcements", a.adminAnnouncementsAPI)
	r.Patch(adminAPIBase+"/announcements", a.adminAnnouncementsAPI)
	r.Get(adminAPIBase+"/footer", a.adminFooterAPI)
	r.Patch(adminAPIBase+"/footer", a.adminFooterAPI)
	r.Get(adminAPIBase+"/branding", a.adminBrandingAPI)
	r.Patch(adminAPIBase+"/branding", a.adminBrandingAPI)
	r.Get(adminAPIBase+"/pages/help", a.adminHelpPagesAPI)
	r.Patch(adminAPIBase+"/pages/help", a.adminHelpPagesAPI)
	r.Get(adminAPIBase+"/pages", a.adminPageSettingsAPI)
	for _, page := range []string{"about", "privacy", "contact", "terms"} {
		r.Get(adminAPIBase+"/pages/"+page, a.adminStaticPageSettingsAPI(page))
		r.Patch(adminAPIBase+"/pages/"+page, a.adminStaticPageSettingsAPI(page))
	}
	r.Delete(adminAPIBase+"/pages/{page}", a.adminPageSettingsAPI)
	r.Post(adminAPIBase+"/pages/{page}/preview", a.adminPageSettingsAPI)
	r.Get(adminAPIBase+"/ssl", a.adminSSLAPI)
	r.Patch(adminAPIBase+"/ssl", a.adminSSLAPI)
	r.Get(adminAPIBase+"/ssl/dns-credentials", a.adminSSLDNSCredentialsAPI)
	r.Patch(adminAPIBase+"/ssl/dns-credentials", a.adminSSLDNSCredentialsAPI)
	r.Post(adminAPIBase+"/ssl/renew", a.adminSSLAPIRenew)
	r.Get(adminAPIBase+"/logs", func(w http.ResponseWriter, r *http.Request) { a.adminLogsAPI(w, r, a.LogDir) })
	r.Get(adminAPIBase+"/logs/settings", a.adminLogToolsAPI)
	r.Patch(adminAPIBase+"/logs/settings", a.adminLogToolsAPI)
	r.Get(adminAPIBase+"/logs/security/fail2ban", a.adminLogToolsAPI)
	r.Post(adminAPIBase+"/logs/test-format", a.adminLogToolsAPI)
	r.Get(adminAPIBase+"/logs/{type}/export", a.adminLogToolsAPI)
	r.Get(adminAPIBase+"/logs/{type}", func(w http.ResponseWriter, r *http.Request) { a.adminLogsAPI(w, r, a.LogDir) })
	r.Delete(adminAPIBase+"/logs/{type}", func(w http.ResponseWriter, r *http.Request) { a.adminLogsAPI(w, r, a.LogDir) })
	r.Get(adminAPIBase+"/logs/{type}/download", func(w http.ResponseWriter, r *http.Request) { a.adminLogsAPI(w, r, a.LogDir) })
	r.Get(adminAPIBase+"/{admin_username}/preferences", a.adminPreferencesAPI)
	r.Patch(adminAPIBase+"/{admin_username}/preferences", a.adminPreferencesAPI)
	adminNotificationsAPIPath := adminAPIBase + "/{admin_username}/notifications"
	r.Get(adminNotificationsAPIPath, a.adminNotificationCenterAPI)
	r.Get(adminNotificationsAPIPath+"/ws", a.adminNotificationWebSocketAPI)
	r.Delete(adminNotificationsAPIPath, a.adminNotificationCenterAPI)
	r.Post(adminNotificationsAPIPath+"/{notification_id}/read", a.adminNotificationReadAPI)
	r.Post(adminNotificationsAPIPath+"/read-all", a.adminNotificationReadAPI)
	r.Get(adminNotificationsAPIPath+"/preferences", a.adminPreferencesAPI)
	r.Patch(adminNotificationsAPIPath+"/preferences", a.adminPreferencesAPI)
	r.Get(adminAPIBase+"/network/tor", a.adminTorAPI)
	r.Patch(adminAPIBase+"/network/tor", a.adminTorAPI)
	r.Post(adminAPIBase+"/network/tor/validate", a.adminTorValidateAPI)
	r.Post(adminAPIBase+"/network/tor/regenerate", a.adminTorRegenerateAPI)
	r.Post(adminAPIBase+"/network/tor/restart", a.adminTorRestartAPI)
	r.Get(adminAPIBase+"/network/tor/vanity", a.adminTorVanityAPI)
	r.Post(adminAPIBase+"/network/tor/vanity", a.adminTorVanityAPI)
	r.Delete(adminAPIBase+"/network/tor/vanity", a.adminTorVanityAPI)
	r.Post(adminAPIBase+"/network/tor/vanity/apply", a.adminTorVanityApplyAPI)
	r.Post(adminAPIBase+"/network/tor/import", a.adminTorImportAPI)
	r.Get(adminAPIBase+"/network/i2p", a.adminI2PAPI)
	r.Patch(adminAPIBase+"/network/i2p", a.adminI2PAPI)
	r.Post(adminAPIBase+"/network/i2p/validate", a.adminI2PValidateAPI)
	r.Post(adminAPIBase+"/network/i2p/regenerate", a.adminI2PRegenerateAPI)
	r.Post(adminAPIBase+"/network/i2p/restart", a.adminI2PRestartAPI)
	r.Get(adminAPIBase+"/security/allowlist", a.adminAllowlistAPI)
	r.Post(adminAPIBase+"/security/allowlist", a.adminAllowlistAPI)
	r.Delete(adminAPIBase+"/security/allowlist/{id}", a.adminAllowlistAPI)
	r.Get(adminAPIBase+"/security/allowlist/check/{ip}", a.adminAllowlistAPI)
	r.Get(adminAPIBase+"/security/settings", a.adminIPBlockSettingsAPI)
	r.Patch(adminAPIBase+"/security/settings", a.adminIPBlockSettingsAPI)
	r.Get(adminAPIBase+"/security/locked-accounts", a.adminAccountLocksAPI)
	for _, kind := range []string{"user", "admin"} {
		r.Delete(adminAPIBase+"/security/locked-accounts/"+kind+"/{id}", a.adminAccountLocksAPI)
	}
	r.Get(adminAPIBase+"/security/tokens", a.adminTokensAPI)
	r.Delete(adminAPIBase+"/security/tokens/{id}", a.adminTokensAPI)
	r.Post(adminAPIBase+"/security/tokens/{id}/rotate", a.adminTokensAPI)
	r.Get(adminAPIBase+"/security/reports", a.adminSecurityReportsAPI)
	r.Get(adminAPIBase+"/security/reports/{tracking_id}", a.adminSecurityReportsAPI)
	r.Patch(adminAPIBase+"/security/reports/{tracking_id}", a.adminSecurityReportsAPI)
	r.Get(adminAPIBase+"/security/auth", a.AdminAuthenticationSettingsAPI)
	r.Patch(adminAPIBase+"/security/auth", a.AdminAuthenticationSettingsAPI)
	for _, family := range []string{"oidc", "ldap", "saml"} {
		providerAPI := adminAPIBase + "/security/auth/" + family + "/providers"
		r.Get(providerAPI, func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Post(providerAPI, func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Get(providerAPI+"/{provider}", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Patch(providerAPI+"/{provider}", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Delete(providerAPI+"/{provider}", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Post(providerAPI+"/{provider}/test", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		r.Post(providerAPI+"/{provider}/identities", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		if family == "saml" {
			r.Get(providerAPI+"/{provider}/metadata", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
			r.Post(providerAPI+"/{provider}/certificate", func(w http.ResponseWriter, r *http.Request) { a.AdminAuthProvidersAPI(w, r, family) })
		}
	}
	adminIPBlocksAPI := adminAPIBase + "/security/blocked-ips"
	r.Get(adminIPBlocksAPI, a.adminIPBlocksAPI)
	r.Post(adminIPBlocksAPI, a.adminIPBlocksAPI)
	r.Get(adminIPBlocksAPI+"/{ip}", a.adminIPBlocksAPI)
	r.Delete(adminIPBlocksAPI+"/{ip}", a.adminIPBlocksAPI)
	r.Patch(adminIPBlocksAPI+"/{ip}", a.adminIPBlocksAPI)
	r.Post(adminIPBlocksAPI+"/bulk", a.adminIPBlocksAPI)
	r.Get(adminIPBlocksAPI+"/export", a.adminIPBlocksAPI)
	r.Delete(adminIPBlocksAPI+"/expired", a.adminIPBlocksAPI)
	adminUpdatesAPI := adminAPIBase + "/updates"
	r.Get(adminUpdatesAPI, a.adminUpdatesAPI)
	r.Patch(adminUpdatesAPI, a.adminUpdatesAPI)
	r.Post(adminUpdatesAPI+"/check", a.adminUpdatesAPI)
	r.Post(adminUpdatesAPI+"/apply", a.adminUpdatesAPI)
	r.Post(adminUpdatesAPI+"/dismiss", a.adminUpdatesAPI)
	adminBlocklistsAPI := adminAPIBase + "/network/blocklists"
	r.Get(adminBlocklistsAPI, func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Patch(adminBlocklistsAPI, func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Get(adminBlocklistsAPI+"/stats", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Get(adminBlocklistsAPI+"/check/{ip}", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Post(adminBlocklistsAPI+"/update", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Post(adminBlocklistsAPI+"/update/{id}", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Post(adminBlocklistsAPI+"/sources", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Patch(adminBlocklistsAPI+"/sources/{id}", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Delete(adminBlocklistsAPI+"/sources/{id}", func(w http.ResponseWriter, r *http.Request) { a.adminBlocklistsAPI(w, r, a.blocklists) })
	r.Get("/api/healthz", a.healthJSON)
	r.Get("/api/autodiscover", a.autodiscoverAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/preferences", a.preferencesAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/preferences", a.preferencesAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/preferences/sync", a.preferencesSyncAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/preferences/sync/import", a.preferencesImportAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/privacy", a.privacyJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/terms", a.termsJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/groups", a.listGroupsJSON)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/groups/{group}", a.getGroupJSON)
	r.With(rejectOrganizationToken).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs", a.listOrganizationsAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs", a.createOrganizationAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/orgs", a.createOrganizationAPI)
	r.With(a.organizationTokenBoundary).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}", a.getOrganizationAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}", a.organizationSettingsAPI)
	r.With(a.organizationTokenBoundary).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members", a.organizationMembersAPI)
	orgAuditAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/orgs/{slug}/security/audit"
	r.With(a.organizationTokenBoundary).Get(orgAuditAPI, a.organizationAuditAPI)
	r.With(a.organizationTokenBoundary).Get(orgAuditAPI+"/retention", a.organizationAuditRetentionAPI)
	r.With(a.organizationTokenBoundary).Patch(orgAuditAPI+"/retention", a.organizationAuditRetentionAPI)
	r.With(a.organizationTokenBoundary).Post(orgAuditAPI+"/export", a.organizationAuditExportAPI)
	r.With(a.organizationTokenBoundary).Get(orgAuditAPI+"/export/{id}", a.organizationAuditExportDownloadAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains", a.userDomainsAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains", a.userDomainsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}", a.userDomainAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}", a.userDomainAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}/verify", a.userDomainVerifyAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}/dns", a.userDomainDNSAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}/ssl", a.userDomainSSLAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}/ssl", a.userDomainSSLAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/domains/{domain}/ssl/renew", a.userDomainSSLAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains", a.orgDomainsAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains", a.orgDomainsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}", a.orgDomainAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}", a.orgDomainAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}/verify", a.orgDomainVerifyAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}/dns", a.orgDomainDNSAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}/ssl", a.orgDomainSSLAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}/ssl", a.orgDomainSSLAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/domains/{domain}/ssl/renew", a.orgDomainSSLAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/settings", a.organizationSettingsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/tokens", a.organizationTokensAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/tokens", a.organizationTokensAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/tokens/{tokenID}", a.organizationTokenAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/tokens/{tokenID}", a.organizationTokenAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/tokens/{tokenID}/rotate", a.rotateOrganizationTokenAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/settings", a.organizationSettingsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/email", a.organizationEmailAPI)
	r.With(a.userAPIAuth).Put("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/email", a.organizationEmailAPI)
	orgEmailPreferencesAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/orgs/{slug}/email/preferences"
	r.With(a.userAPIAuth).Get(orgEmailPreferencesAPIPath, a.organizationEmailPreferencesAPI)
	r.With(a.userAPIAuth).Put(orgEmailPreferencesAPIPath, a.organizationEmailPreferencesAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/transfer", a.organizationTransferAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members", a.organizationMembersAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members/me", a.leaveOrganizationAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/invites", a.organizationInvitesAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/invites", a.organizationInvitesAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/invites/{inviteID}", a.organizationInviteAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/security/sessions", a.organizationSessionsAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/security/sessions/{session_id}", a.organizationSessionsAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/invite/accept/{token}", a.organizationInviteAcceptPage)
	r.With(a.organizationTokenBoundary).Get("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members/{userID}", a.organizationMemberAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members/{userID}", a.organizationMemberAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}/members/{userID}", a.organizationMemberAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/orgs/{slug}", a.deleteOrganizationAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/orgs/invites", a.organizationCreationInviteAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/login", a.userAPILogin)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/2fa", a.authTwoFactor)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/recovery/use", a.authRecoveryUse)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/passkey/challenge", a.passkeyLoginChallenge)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/passkey/verify", a.passkeyLoginVerify)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/tokens", a.userTokensAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/tokens", a.userTokensAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/tokens/{id}", a.userTokenDetailsAPI)
	r.With(a.userAPIAuth).Delete("/api/"+a.configSnapshot().Server.APIVersion+"/users/tokens/{id}", a.revokeUserTokenAPI)
	r.With(a.userAPIAuth).Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/tokens/{id}/rotate", a.rotateUserTokenAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings", a.userSettingsAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings", a.userSettingsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings/privacy", a.userPrivacySettingsAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings/privacy", a.userPrivacySettingsAPI)
	r.With(a.userAPIAuth).Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings/appearance", a.userAppearanceSettingsAPI)
	r.With(a.userAPIAuth).Patch("/api/"+a.configSnapshot().Server.APIVersion+"/users/settings/appearance", a.userAppearanceSettingsAPI)
	userConsentsAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/users/consents"
	r.With(a.userAPIAuth).Get(userConsentsAPIPath, a.userConsentsAPI)
	r.With(a.userAPIAuth).Patch(userConsentsAPIPath, a.userConsentsAPI)
	r.With(a.userAPIAuth).Post(userConsentsAPIPath+"/import", a.userConsentsImportAPI)
	userDataAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/users/data"
	r.Post(userDataAPIPath+"/export", a.userDataExportAPI)
	r.Get(userDataAPIPath+"/export/{id}", a.userDataExportDownload)
	r.Get(userDataAPIPath+"/requests/{request_id}", a.userDataRequestAPI)
	r.Post(userDataAPIPath+"/delete", a.userDataDeleteAPI)
	r.Post(userDataAPIPath+"/delete/{request_id}/cancel", a.userDataDeleteCancelAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/reauthenticate", a.userReauthenticate)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/users/reauthenticate/passkey/challenge", a.userReauthenticatePasskeyChallenge)
	userNotificationsAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/users/notifications"
	r.With(a.userAPIAuth).Get(userNotificationsAPIPath, a.userNotificationCenterAPI)
	r.With(a.userAPIAuth).Get(userNotificationsAPIPath+"/ws", a.userNotificationWebSocketAPI)
	r.With(a.userAPIAuth).Delete(userNotificationsAPIPath, a.userNotificationCenterAPI)
	r.With(a.userAPIAuth).Post(userNotificationsAPIPath+"/{notification_id}/read", a.userNotificationReadAPI)
	r.With(a.userAPIAuth).Post(userNotificationsAPIPath+"/read-all", a.userNotificationReadAPI)
	r.With(a.userAPIAuth).Get(userNotificationsAPIPath+"/preferences", a.userNotificationPreferencesAPI)
	r.With(a.userAPIAuth).Patch(userNotificationsAPIPath+"/preferences", a.userNotificationPreferencesAPI)
	userSecurityAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/users/security"
	r.Get(userSecurityAPIPath, a.userSecurityAPI)
	r.Post(userSecurityAPIPath+"/password", a.userPasswordAPI)
	r.Get(userSecurityAPIPath+"/sessions", a.userSecuritySessionsAPI)
	r.Delete(userSecurityAPIPath+"/sessions/{session_id}", a.userSecuritySessionAPI)
	r.Get(userSecurityAPIPath+"/2fa", a.userSecurityTOTPAPI)
	r.Post(userSecurityAPIPath+"/2fa/start", a.userSecurityTOTPEnableAPI)
	r.Post(userSecurityAPIPath+"/2fa/verify", a.userSecurityTOTPEnableAPI)
	r.Post(userSecurityAPIPath+"/2fa/disable", a.userSecurityTOTPDisableAPI)
	r.Get(userSecurityAPIPath+"/recovery", a.userSecurityRecoveryAPI)
	r.Post(userSecurityAPIPath+"/recovery/regenerate", a.userSecurityRecoveryRegenerateAPI)
	r.Post(userSecurityAPIPath+"/recovery-keys/ack", a.userPasskeyRecoveryAckAPI)
	userPasskeysAPIPath := userSecurityAPIPath + "/passkeys"
	r.Get(userPasskeysAPIPath, a.userPasskeyAPI)
	r.Post(userPasskeysAPIPath+"/registration/start", a.userPasskeyAPI)
	r.Post(userPasskeysAPIPath+"/registration/complete", a.userPasskeyAPI)
	r.Delete(userPasskeysAPIPath+"/{passkey_id}", a.userPasskeyAPI)
	userProfileAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/users"
	r.With(a.userAPIAuth).Get(userProfileAPI, a.userProfileAPI)
	r.With(a.userAPIAuth).Patch(userProfileAPI, a.userProfileAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/users/{username}", a.publicUserProfileAPI)
	avatarAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/users/avatar"
	r.With(a.userAPIAuth).Get(avatarAPIPath, a.userAvatarAPI)
	r.With(a.userAPIAuth).Post(avatarAPIPath, a.userAvatarAPI)
	r.With(a.userAPIAuth).Patch(avatarAPIPath, a.userAvatarAPI)
	r.With(a.userAPIAuth).Delete(avatarAPIPath, a.userAvatarAPI)
	orgAvatarAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/orgs/{slug}/avatar"
	r.With(a.userAPIAuth).Get(orgAvatarAPIPath, a.organizationAvatarAPI)
	r.With(a.userAPIAuth).Post(orgAvatarAPIPath, a.organizationAvatarAPI)
	r.With(a.userAPIAuth).Patch(orgAvatarAPIPath, a.organizationAvatarAPI)
	r.With(a.userAPIAuth).Delete(orgAvatarAPIPath, a.organizationAvatarAPI)
	r.Get("/uploads/avatars/{owner_type}_{owner_id}_{size}.{extension}", a.serveAvatar)
	r.Get("/server/avatar-default", a.avatarDefault)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/groups/{group}/articles", a.listArticlesJSON)
	groupSubscriptionsAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/groups/{group}/subscriptions"
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/auth/check", a.authCheckAPI)
	publicReportsAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/reports"
	r.Post(publicReportsAPI+"/{name}", a.publicReportAPI)
	for _, name := range publicReportNames {
		r.Post(publicReportsAPI+"/"+name, a.publicReportAPIFor(name))
	}
	r.Get(adminAPIBase+"/reports", a.adminReportsAPI)
	r.Get(adminAPIBase+"/reports/{type}", a.adminReportsAPI)
	r.With(a.userAPIAuth).Get(groupSubscriptionsAPI, a.groupSubscriptionsAPI)
	r.With(a.userAPIAuth).Post(groupSubscriptionsAPI, a.groupSubscriptionsAPI)
	r.With(a.userAPIAuth).Patch(groupSubscriptionsAPI, a.groupSubscriptionsAPI)
	r.With(a.userAPIAuth).Delete(groupSubscriptionsAPI, a.groupSubscriptionsAPI)
	groupSubscriptionRequestsAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/groups/{group}/subscriptions/requests"
	r.Get(groupSubscriptionRequestsAPI, a.groupSubscriptionRequestsAPI)
	r.Post(groupSubscriptionRequestsAPI+"/{subscription_id}", a.groupSubscriptionRequestDecisionAPI)
	groupModerationAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/groups/{group}/moderation"
	r.Get(groupModerationAPI, a.groupModerationAPI)
	r.Post(groupModerationAPI+"/{message_id}", a.groupModerationAPI)
	groupSubscribersAdminAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/groups/{group}/subscribers"
	r.Get(groupSubscribersAdminAPI, a.groupSubscribersAdminAPI)
	r.Post(groupSubscribersAdminAPI, a.groupSubscribersAdminAPI)
	r.Post(groupSubscribersAdminAPI+"/import", a.groupSubscribersCSVImportAPI)
	r.Patch(groupSubscribersAdminAPI, a.groupSubscribersAdminAPI)
	r.Delete(groupSubscribersAdminAPI, a.groupSubscribersAdminAPI)
	webhooksAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/webhooks"
	r.Get(webhooksAPIPath, a.clientWebhooksAdminAPI)
	r.Post(webhooksAPIPath, a.clientWebhooksAdminAPI)
	r.Get(webhooksAPIPath+"/{webhook}", a.clientWebhooksAdminAPI)
	r.Patch(webhooksAPIPath+"/{webhook}", a.clientWebhooksAdminAPI)
	r.Delete(webhooksAPIPath+"/{webhook}", a.clientWebhooksAdminAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/articles/{message_id}", a.getArticleJSON)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/groups", a.createGroupJSON)
	r.Patch("/api/"+a.configSnapshot().Server.APIVersion+"/groups/{group}", a.updateGroupJSON)
	r.Delete("/api/"+a.configSnapshot().Server.APIVersion+"/groups/{group}", a.deleteGroupJSON)
	groupModeratorsAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/groups/{group}/moderators"
	r.Get(groupModeratorsAPI, a.adminGroupModeratorsAPI)
	r.Post(groupModeratorsAPI, a.adminGroupModeratorsAPI)
	clientAdminAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/client-admin/users"
	r.Get(clientAdminAPI, a.clientUsersAdminAPI)
	r.Post(clientAdminAPI, a.clientUsersAdminAPI)
	r.Patch(clientAdminAPI+"/{user_id}", a.clientUsersAdminAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/articles/search", a.clientArticleSearchAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/articles/{message_id}/cancel", a.clientArticleAdminAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/groups/{group}/senders/{action}", a.groupSenderHoldAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/audit-logs", a.clientAuditAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/audit-logs/export", a.clientAuditAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/status", a.clientServerStatusAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/config/reload", a.configReloadAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/imports/{format}", a.importAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/contact", a.securityContactAPI)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/contact", a.securityContactAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/security", a.publicSecurityAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/security/policy", a.securityPolicyAPI)
	adminSecurityPolicyAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/security/policy"
	r.Get(adminSecurityPolicyAPIPath, a.adminSecurityPolicyAPI)
	r.Put(adminSecurityPolicyAPIPath, a.adminSecurityPolicyAPI)
	r.Delete(adminSecurityPolicyAPIPath, a.adminSecurityPolicyAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/security/thanks", a.securityThanksAPI)
	adminSecurityAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile/security"
	adminProfileAPIPath := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/{admin_username}/profile"
	r.Get(adminProfileAPIPath, a.adminProfileAPI)
	r.Patch(adminProfileAPIPath, a.adminProfileAPI)
	r.Post(adminProfileAPIPath+"/password", a.adminPasswordAPI)
	r.Get(adminProfileAPIPath+"/token", a.adminProfileTokenAPI)
	r.Post(adminProfileAPIPath+"/token", a.adminProfileTokenAPI)
	r.Get(adminSecurityAPIPath, a.adminSecurityAPI)
	r.Get(adminSecurityAPIPath+"/sessions", a.adminSessionsAPI)
	r.Delete(adminSecurityAPIPath+"/sessions/{id}", a.adminSessionsAPI)
	for _, suffix := range []string{"/totp/setup", "/totp/verify", "/recovery-keys/ack", "/totp/disable", "/totp/recovery-keys"} {
		r.Post(adminSecurityAPIPath+suffix, a.adminSecurityAPI)
	}
	adminPasskeyAPIPath := adminSecurityAPIPath + "/passkey"
	r.Post(adminPasskeyAPIPath+"/setup", a.adminPasskeyAPI)
	r.Post(adminPasskeyAPIPath+"/register", a.adminPasskeyAPI)
	r.Patch(adminPasskeyAPIPath+"/{id}", a.adminPasskeyAPI)
	r.Delete(adminPasskeyAPIPath+"/{id}", a.adminPasskeyAPI)
	adminEmailAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/email"
	adminWebAPI := adminAPIBase + "/web"
	r.Get(adminWebAPI, a.adminWebAPI)
	r.Patch(adminWebAPI, a.adminWebAPI)
	for _, webResource := range []string{"robots", "security", "well-known"} {
		resourceAPI := adminWebAPI + "/" + webResource
		r.Get(resourceAPI, a.adminWebResourceAPI)
	}
	r.Patch(adminWebAPI+"/robots", a.adminWebResourceAPI)
	r.Patch(adminWebAPI+"/security", a.adminWebResourceAPI)
	r.Get(adminWebAPI+"/robots/preview", a.adminWebPreviewAPI)
	r.Get(adminWebAPI+"/security/preview", a.adminWebPreviewAPI)
	r.Get(adminWebAPI+"/well-known/preview/{name}", a.adminWellKnownPreviewAPI)
	domainAdminAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/domains"
	r.Get(domainAdminAPI, a.adminDomainsAPI)
	r.Get(domainAdminAPI+"/{domain}", a.adminDomainsAPI)
	r.Delete(domainAdminAPI+"/{domain}", a.adminDomainsAPI)
	r.Post(domainAdminAPI+"/{domain}/suspend", a.adminDomainsAPI)
	r.Post(domainAdminAPI+"/{domain}/unsuspend", a.adminDomainsAPI)
	r.Post(domainAdminAPI+"/{domain}/ssl/renew", a.adminDomainsAPI)
	r.Get(adminEmailAPI, a.adminEmailSettingsAPI)
	r.Patch(adminEmailAPI, a.adminEmailSettingsAPI)
	r.Post(adminEmailAPI+"/test", a.adminEmailTestAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/security/ratelimit", a.adminRateLimitSettingsAPI)
	r.Patch("/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/security/ratelimit", a.adminRateLimitSettingsAPI)
	r.Get(adminEmailAPI+"/templates", a.adminEmailTemplates)
	r.Get(adminEmailAPI+"/templates/{name}", a.adminEmailTemplates)
	r.Put(adminEmailAPI+"/templates/{name}", a.adminEmailTemplates)
	r.Post(adminEmailAPI+"/templates/{name}/reset", a.adminEmailTemplates)
	r.Post(adminEmailAPI+"/templates/{name}/preview", a.adminEmailTemplatePreview)
	r.Post(adminEmailAPI+"/templates/{name}/test", a.adminEmailTemplateTestAPI)
	backupAdminAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/backup"
	r.Get(backupAdminAPI, a.adminBackupsAPI)
	r.Post(backupAdminAPI, a.adminBackupsAPI)
	r.Get(backupAdminAPI+"/{id}", a.adminBackupsAPI)
	r.Delete(backupAdminAPI+"/{id}", a.adminBackupsAPI)
	r.Get(backupAdminAPI+"/{id}/download", a.adminBackupsAPI)
	r.Post(backupAdminAPI+"/restore", a.adminBackupsAPI)
	r.Post(backupAdminAPI+"/test", a.adminBackupsAPI)
	r.Get(backupAdminAPI+"/settings", a.adminBackupsAPI)
	r.Patch(backupAdminAPI+"/settings", a.adminBackupsAPI)
	peersAPI := "/api/" + a.configSnapshot().Server.APIVersion + "/peers"
	r.Get(peersAPI, a.adminPeersAPI)
	r.Post(peersAPI, a.adminPeersAPI)
	r.Get(peersAPI+"/{peer}", a.adminPeersAPI)
	r.Patch(peersAPI+"/{peer}", a.adminPeersAPI)
	r.Delete(peersAPI+"/{peer}", a.adminPeersAPI)
	r.Post(peersAPI+"/{peer}/test", a.adminPeersAPI)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/swagger", a.openAPI)
	r.Get("/api/swagger", a.openAPI)
	r.Get("/api/graphql", a.graphQL)
	r.Post("/api/graphql", a.graphQL)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/server/graphql", a.graphQL)
	r.Post("/api/"+a.configSnapshot().Server.APIVersion+"/server/graphql", a.graphQL)
	r.Get("/api/"+a.configSnapshot().Server.APIVersion+"/cli/binaries/{filename}", a.cliBinaryAPI)
	if err := validateAdminRootRoutes(r, a.configSnapshot().Server.AdminPath, a.configSnapshot().Server.APIVersion); err != nil {
		panic(err)
	}
	return r
}

func validateAdminRootRoutes(router chi.Router, adminPath, apiVersion string) error {
	prefixes := []string{
		"/server/" + adminPath,
		"/api/" + apiVersion + "/server/" + adminPath,
	}
	return chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		for _, prefix := range prefixes {
			if route != prefix && !strings.HasPrefix(route, prefix+"/") {
				continue
			}
			child := strings.TrimPrefix(route, prefix)
			child = strings.TrimPrefix(child, "/")
			if child == "" {
				return nil
			}
			first, _, _ := strings.Cut(child, "/")
			if !adminroute.IsValidRootChild(first, "{admin_username}") {
				return fmt.Errorf("invalid administrator route %s %s: undeclared root section %q", method, route, first)
			}
			return nil
		}
		return nil
	})
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.Handler().ServeHTTP(w, r)
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connectOrigins := make([]string, 0)
		for origin := range a.resolvedCORSOrigins(r).allowed {
			connectOrigins = append(connectOrigins, origin)
		}
		sort.Strings(connectOrigins)
		connectSource := "'self'"
		scriptSource, frameSource, imageSource := "'self'", "'self'", "'self'"
		if scriptHost, connectHost, imageHost := trackingCSPHosts(a.configSnapshot().Server.Tracking); scriptHost != "" {
			scriptSource += " " + scriptHost
			connectSource += " " + connectHost
			if imageHost != "" {
				imageSource += " " + imageHost
			}
		}
		if len(connectOrigins) > 0 {
			connectSource += " " + strings.Join(connectOrigins, " ")
		}
		isContactRoute := r.URL.Path == "/server/contact" || strings.HasSuffix(r.URL.Path, "/server/contact")
		if isContactRoute {
			switch a.contactCaptchaProvider(r) {
			case "recaptcha":
				scriptSource += " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"
				frameSource += " https://www.google.com/recaptcha/"
				connectSource += " https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"
			case "hcaptcha":
				scriptSource += " https://js.hcaptcha.com https://hcaptcha.com https://*.hcaptcha.com"
				frameSource += " https://hcaptcha.com https://*.hcaptcha.com"
				connectSource += " https://hcaptcha.com https://*.hcaptcha.com"
			}
		}
		csp := "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src " + scriptSource + "; style-src 'self'; img-src " + imageSource + "; frame-src " + frameSource + "; connect-src " + connectSource
		headerName := "Content-Security-Policy"
		cspMode := a.configSnapshot().Web.CSP.Mode
		if cspMode == "report-only" || cspMode == "" && a.configSnapshot().Server.Mode == "development" {
			headerName = "Content-Security-Policy-Report-Only"
		}
		cfg := a.configSnapshot()
		defaultReportURL := a.BuildURL(r, "/api/"+cfg.Server.APIVersion+"/server/reports/default")
		nelReportURL := a.BuildURL(r, "/api/"+cfg.Server.APIVersion+"/server/reports/nel")
		w.Header().Set("Reporting-Endpoints", fmt.Sprintf("default=%q, nel=%q", defaultReportURL, nelReportURL))
		defaultReport, _ := json.Marshal(map[string]any{"group": "default", "max_age": 10886400, "endpoints": []map[string]string{{"url": defaultReportURL}}})
		nelReport, _ := json.Marshal(map[string]any{"group": "nel", "max_age": 10886400, "endpoints": []map[string]string{{"url": nelReportURL}}})
		w.Header().Add("Report-To", string(defaultReport))
		w.Header().Add("Report-To", string(nelReport))
		if cfg.Web.CSP.ReportsEnabled {
			csp += "; report-to default; report-uri " + a.BuildURL(r, "/api/"+cfg.Server.APIVersion+"/server/reports/csp")
		}
		if cfg.Web.Headers.NEL.Enabled {
			nelHeader, _ := json.Marshal(map[string]any{
				"report_to": "nel", "max_age": cfg.Web.Headers.NEL.MaxAgeSeconds,
				"include_subdomains": cfg.Web.Headers.NEL.IncludeSubdomains,
				"failure_fraction":   cfg.Web.Headers.NEL.SampleRate,
			})
			w.Header().Set("NEL", string(nelHeader))
		}
		if cfg.Web.HSTS.Enabled && cfg.Web.HSTS.MaxAgeSeconds > 0 && secureRequest(a, r) {
			directives := []string{fmt.Sprintf("max-age=%d", cfg.Web.HSTS.MaxAgeSeconds)}
			if cfg.Web.HSTS.IncludeSubdomains {
				directives = append(directives, "includeSubDomains")
			}
			if cfg.Web.HSTS.Preload {
				directives = append(directives, "preload")
			}
			w.Header().Set("Strict-Transport-Security", strings.Join(directives, "; "))
		}
		w.Header().Set(headerName, csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		sensitiveLink := redactedSensitivePath(r.URL.Path) != r.URL.Path || strings.HasPrefix(r.URL.Path, "/server/security/report/")
		referrerPolicy := "strict-origin-when-cross-origin"
		if sensitiveLink {
			referrerPolicy = "no-referrer"
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("Referrer-Policy", referrerPolicy)
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", cfg.Web.Headers.CrossDomainPolicies)
		if cfg.Web.Headers.DNSPrefetchControl != "" {
			w.Header().Set("X-DNS-Prefetch-Control", cfg.Web.Headers.DNSPrefetchControl)
		}
		if cfg.Web.Headers.OriginAgentCluster {
			w.Header().Set("Origin-Agent-Cluster", "?1")
		}
		w.Header().Set("Cross-Origin-Opener-Policy", cfg.Web.Headers.COOP)
		w.Header().Set("Cross-Origin-Embedder-Policy", cfg.Web.Headers.COEP)
		w.Header().Set("Cross-Origin-Resource-Policy", cfg.Web.Headers.CORP)
		next.ServeHTTP(w, r)
	})
}

func secureRequest(a *App, r *http.Request) bool {
	return r.TLS != nil || a.isTrustedPeer(r) && forwardedScheme(r) == "https"
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	groups, err := a.visibleGroups(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writePage(w, r, http.StatusOK, "usenexus", "Bridge Usenet and mailing-list workflows.", groups)
}

func (a *App) groupList(w http.ResponseWriter, r *http.Request) {
	groups, err := a.visibleGroups(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writePage(w, r, http.StatusOK, "Newsgroups", "Groups hosted on this server", groups)
}

func (a *App) visibleGroups(r *http.Request) ([]store.Group, error) {
	groups, err := a.Store.ListGroups(r.Context())
	if err != nil {
		return nil, err
	}
	visible := make([]store.Group, 0, len(groups))
	canViewPrivate := a.hasUserOrAdminSession(r)
	for _, group := range groups {
		if group.Visibility == "public" || canViewPrivate {
			visible = append(visible, group)
		}
	}
	return visible, nil
}

func (a *App) groupPage(w http.ResponseWriter, r *http.Request) {
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	_, user, hasUser := a.currentUser(r)
	_, _, isAdmin := a.currentAdmin(r)
	var body strings.Builder
	if group.Description != "" {
		fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(group.Description))
	}
	fmt.Fprintf(&body, `<p>Articles %d–%d · <a href="/groups/%s/articles">Browse archive</a></p>`, group.ArticleLow, group.ArticleHigh, url.PathEscape(group.Name))
	if group.Visibility == "private" && !isAdmin {
		confirmed := false
		if hasUser {
			if subscription, subErr := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID); subErr == nil {
				confirmed = subscription.Confirmed
			}
		}
		if !confirmed {
			body.Reset()
			if group.Description != "" {
				fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(group.Description))
			}
			body.WriteString(`<p>This is a private group. Sign in as a member to browse its archive.</p>`)
			a.userForm(w, r, userPageData{Title: group.Name, Body: template.HTML(body.String())}, http.StatusOK)
			return
		}
	}
	if group.Visibility == "public" {
		if hasUser {
			subscription, subErr := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
			if subErr == nil && subscription.Confirmed {
				body.WriteString(`<p>You are subscribed. <a href="/users/subscriptions">Manage your subscriptions</a>.</p>`)
			} else if subErr == nil && subscription.MembershipStatus != "rejected" {
				if subscription.MembershipStatus == "pending_review" {
					fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Your email is confirmed. Your membership request is waiting for moderator review.")))
				} else {
					fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Check your email to confirm your subscription.")))
				}
			} else if errors.Is(subErr, sql.ErrNoRows) || subErr == nil && subscription.MembershipStatus == "rejected" {
				if subErr == nil {
					fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Your membership request was not approved. You can submit a new request on the group page.")))
				}
				csrf, csrfErr := a.userFormCSRFToken(w, r)
				if csrfErr != nil {
					a.internalError(w, r, csrfErr)
					return
				}
				csrf = template.HTMLEscapeString(csrf)
				if csrf != "" {
					fmt.Fprintf(&body, `<form method="post" action="/groups/%s/subscribe"><input type="hidden" name="csrf_token" value="%s"><label for="delivery_mode">%s</label><select id="delivery_mode" name="delivery_mode">`, url.PathEscape(group.Name), csrf, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Email delivery")))
					modeLabels := []struct{ value, label string }{{"realtime", "Every article"}, {"digest", "Digest"}, {"nomail", "No email"}, {"announcement", "Announcements only"}}
					defaultMode := group.DefaultDeliveryMode
					if defaultMode == "" {
						defaultMode = "realtime"
					}
					for _, mode := range modeLabels {
						selected := ""
						if defaultMode == mode.value {
							selected = ` selected="selected"`
						}
						fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, mode.value, selected, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), mode.label)))
					}
					body.WriteString(`</select>`)
					if group.MembershipModerated {
						fmt.Fprintf(&body, `<label for="subscription-comment">%s</label><textarea id="subscription-comment" name="comment" maxlength="500"></textarea>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Reason for requesting membership (optional)")))
					}
					body.WriteString(`<button type="submit">Subscribe</button></form>`)
				} else {
					body.WriteString(`<p>Sign in again to subscribe. <a href="/server/auth/login">Sign in</a>.</p>`)
				}
			} else {
				a.internalError(w, r, subErr)
				return
			}
		} else {
			body.WriteString(`<p><a href="/server/auth/login">Sign in</a> to subscribe to this group.</p>`)
		}
		fmt.Fprintf(&body, `<p><a href="/groups/%s/feed.xml">Atom feed</a> · <a href="/groups/%s/rss.xml">RSS feed</a></p>`, url.PathEscape(group.Name), url.PathEscape(group.Name))
	}
	a.userForm(w, r, userPageData{Title: group.Name, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) publicUserProfile(w http.ResponseWriter, r *http.Request) {
	_, viewer, authenticated := a.currentUser(r)
	viewerID := ""
	if authenticated {
		viewerID = viewer.ID
	}
	profile, err := a.Store.UserProfileByUsername(r.Context(), chi.URLParam(r, "username"), viewerID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	name := profile.DisplayName
	if name == "" {
		name = profile.Username
	}
	avatarURLs, _ := profile.Avatar["urls"].(map[string]string)
	if a.isTorRequest(r) {
		avatarURLs = map[string]string{"128": "/server/avatar-default"}
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<article class="user-profile"><img src="%s" alt="Avatar for %s" width="128" height="128"><h2>%s</h2><p>@%s</p>`, template.HTMLEscapeString(avatarURLs["128"]), template.HTMLEscapeString(name), template.HTMLEscapeString(name), template.HTMLEscapeString(profile.Username))
	if profile.Verified {
		body.WriteString(`<p>Email verified</p>`)
	}
	for _, field := range []struct{ label, value string }{{"Biography", profile.Bio}, {"Location", profile.Location}, {"Website", profile.Website}, {"Email", profile.Email}} {
		if field.value != "" {
			fmt.Fprintf(&body, `<p><strong>%s:</strong> %s</p>`, template.HTMLEscapeString(field.label), template.HTMLEscapeString(field.value))
		}
	}
	fmt.Fprintf(&body, `<p>Joined %s</p></article>`, template.HTMLEscapeString(profile.CreatedAt.Format("2006-01-02")))
	a.userForm(w, r, userPageData{Title: name + " · usenexus profile", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) publicUserProfileAPI(w http.ResponseWriter, r *http.Request) {
	_, viewer, authenticated := a.currentUser(r)
	viewerID := ""
	if authenticated {
		viewerID = viewer.ID
	}
	profile, err := a.Store.UserProfileByUsername(r.Context(), chi.URLParam(r, "username"), viewerID)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User profile was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if a.isTorRequest(r) {
		profile.Avatar = map[string]any{"type": "default", "urls": map[string]string{"256": "/server/avatar-default", "128": "/server/avatar-default", "64": "/server/avatar-default", "32": "/server/avatar-default"}}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": profile})
}

func (a *App) publicUserSearch(w http.ResponseWriter, r *http.Request) {
	profiles, err := a.Store.SearchPublicUsers(r.Context(), r.URL.Query().Get("q"), 50)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString(`<form method="get" action="/users/search"><label for="q">Search users</label><input id="q" name="q" type="search" minlength="2" maxlength="100" value="` + template.HTMLEscapeString(r.URL.Query().Get("q")) + `"><button type="submit">Search</button></form><ul>`)
	for _, profile := range profiles {
		name := profile.DisplayName
		if name == "" {
			name = profile.Username
		}
		fmt.Fprintf(&body, `<li><a href="/users/%s">%s (@%s)</a></li>`, template.HTMLEscapeString(profile.Username), template.HTMLEscapeString(name), template.HTMLEscapeString(profile.Username))
	}
	body.WriteString(`</ul>`)
	a.userForm(w, r, userPageData{Title: "Search users", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) articleListPage(w http.ResponseWriter, r *http.Request) {
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && group.Visibility != "public" && !a.hasUserOrAdminSession(r)) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	articles, err := a.Store.ListVisibleGroupArticles(r.Context(), group.Name, 50)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeArticleListPage(w, r, group, articles, a)
}

func (a *App) articlePage(w http.ResponseWriter, r *http.Request) {
	article, body, err := a.Store.PublicArticle(r.Context(), decodedURLParam(r, "messageID"))
	if errors.Is(err, sql.ErrNoRows) && a.hasUserOrAdminSession(r) {
		article, body, err = a.Store.VisibleArticle(r.Context(), decodedURLParam(r, "messageID"))
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	writeArticlePage(w, r, article, body, a)
}

type dashboardScheduledTask struct {
	ID      string
	Label   string
	NextRun string
	Status  string
}

func (a *App) admin(w http.ResponseWriter, r *http.Request) {
	if a.currentSetupTokenScope() != "" {
		cookie, cookieErr := r.Cookie(a.adminSessionCookieName())
		if cookieErr != nil {
			a.setupPage(w, r)
			return
		}
		session, sessionErr := a.Store.SessionByToken(r.Context(), service.HashToken(cookie.Value))
		if sessionErr != nil || a.adminRecoveryPending(r.Context(), session.AdminID) {
			a.setupPage(w, r)
			return
		}
	}
	hasAdmin, err := a.Store.HasAdmin(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !hasAdmin {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/setup", http.StatusSeeOther)
		return
	}
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	groups, err := a.Store.ListGroups(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	schedulerTasks, err := a.Store.SchedulerTasks(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	upcomingTasks := make([]dashboardScheduledTask, 0, 5)
	for _, task := range schedulerTasks {
		if !task.Enabled || task.NextRun <= 0 {
			continue
		}
		status := task.LastStatus
		if status == "" {
			status = "pending"
		}
		upcomingTasks = append(upcomingTasks, dashboardScheduledTask{
			ID: task.ID, Label: schedulerTaskLabel(task.ID), NextRun: time.Unix(task.NextRun, 0).UTC().Format("2006-01-02 15:04:05 UTC"), Status: status,
		})
	}
	sort.Slice(upcomingTasks, func(i, j int) bool { return upcomingTasks[i].NextRun < upcomingTasks[j].NextRun })
	if len(upcomingTasks) > 5 {
		upcomingTasks = upcomingTasks[:5]
	}
	csrf := a.adminCSRFCookie(w, r, session)
	language := requestLanguage(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = adminDashboardTemplate.Execute(w, struct {
		Username     string
		PageLang     string
		PageDir      string
		HealthStatus string
		Uptime       string
		Requests24h  int64
		Errors24h    int64
		Scheduled    []dashboardScheduledTask
		CSRF         string
		Theme        string
		NextTheme    string
		ThemeIcon    string
		GuestCSRF    string
		APIVersion   string
		HTTPAddress  string
		NNTPAddress  string
		NNTPSAddress string
		SMTPAddress  string
		AdminPath    string
		EmailEnabled bool
		Groups       []store.Group
	}{Username: admin.Username, PageLang: language, PageDir: i18n.Direction(language), HealthStatus: a.buildHealthResponse().Status, Uptime: formatHealthUptime(time.Since(a.started)), Requests24h: func() int64 { _, count, _ := a.metricsState.requestStats(time.Now()); return count }(), Errors24h: a.metricsState.requestErrorStats(time.Now()), Scheduled: upcomingTasks, CSRF: csrf, Theme: preferenceTheme(r), NextTheme: nextPreferenceTheme(preferenceTheme(r)), ThemeIcon: themeIcon(preferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a), APIVersion: a.configSnapshot().Server.APIVersion,
		HTTPAddress: fmt.Sprintf("%s:%d", strings.Trim(a.configSnapshot().Server.Address, "[]"), a.configSnapshot().Server.Port),
		NNTPAddress: fmt.Sprintf("%s:%d", strings.Trim(a.configSnapshot().NNTP.Address, "[]"), a.configSnapshot().NNTP.Port),
		NNTPSAddress: func() string {
			if !a.configSnapshot().Server.SSL.Enabled || a.configSnapshot().NNTP.TLSPort == 0 {
				return "disabled"
			}
			return fmt.Sprintf("%s:%d", strings.Trim(a.configSnapshot().NNTP.Address, "[]"), a.configSnapshot().NNTP.TLSPort)
		}(),
		SMTPAddress: smtpListenerSummary(a.configSnapshot()),
		AdminPath:   a.configSnapshot().Server.AdminPath, EmailEnabled: a.emailConfigured(),
		Groups: groups})
}

func (a *App) about(w http.ResponseWriter, r *http.Request) {
	writeInfoPage(w, r, translateInfoPageData(requestLanguage(r), a.configSnapshot().Server.APIVersion, a.aboutContent(r)), a)
}

func (a *App) aboutJSON(w http.ResponseWriter, r *http.Request) {
	format, content, usable := a.operatorContentSource(r, "about")
	if !usable {
		format = "md"
		content = "## One shared archive\n\nArticles are stored once with their Message-ID, headers, group membership, and body. The web archive and NNTP protocol read the same records.\n\n## Protocols and community tools\n\n- NNTP and NNTPS access for standards-based newsreaders.\n- Public group and article pages with a versioned JSON API.\n- Subscriber accounts, self-service settings, and scoped API tokens.\n- Inbound email delivery to a list address can add a message to its corresponding public newsgroup.\n- Moderation, mailing-list delivery, and Usenet peering are part of the product definition in IDEA.md.\n\n## Project\n\nusenexus is maintained by webappsgo."
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"title": translateServerPageText(requestLanguage(r), "About usenexus"), "content": content, "format": publicContentFormat(format)}})
}

func publicContentFormat(format string) string {
	switch format {
	case "html":
		return "html"
	case "txt":
		return "text"
	default:
		return "markdown"
	}
}

func translateInfoPageData(language, apiVersion string, page infoPageData) infoPageData {
	page.Title = translateServerPageText(language, page.Title)
	page.Description = translateServerPageText(language, page.Description)
	for sectionIndex := range page.Sections {
		section := &page.Sections[sectionIndex]
		section.Title = translateServerPageText(language, section.Title)
		section.Text = translateServerPageText(language, section.Text)
		for itemIndex := range section.Items {
			item := section.Items[itemIndex]
			apiBase := "/api/" + apiVersion
			if strings.Contains(item, apiBase) {
				source := strings.ReplaceAll(item, apiBase, "{api}")
				section.Items[itemIndex] = i18n.TranslateFormat(language, serverPageTranslationKey(source), map[string]string{"api": apiBase})
			} else {
				section.Items[itemIndex] = translateServerPageText(language, item)
			}
		}
		for linkIndex := range section.Links {
			section.Links[linkIndex].Text = translateServerPageText(language, section.Links[linkIndex].Text)
		}
	}
	return page
}

func (a *App) aboutContent(r *http.Request) infoPageData {
	page := infoPageData{
		Title:       "About usenexus",
		Description: "usenexus is a self-hosted Usenet and mailing-list bridge. It joins NNTP and email list workflows around a shared article archive, so readers and subscribers can work with the same discussions.",
		Sections: []infoPageSection{
			{Title: "One shared archive", Text: "Articles are stored once with their Message-ID, headers, group membership, and body. The web archive and NNTP protocol read the same records."},
			{Title: "Protocols and community tools", Items: []string{"NNTP and NNTPS access for standards-based newsreaders.", "Public group and article pages with a versioned JSON API.", "Subscriber accounts, self-service settings, and scoped API tokens.", "Inbound email delivery to a list address can add a message to its corresponding public newsgroup.", "Moderation, mailing-list delivery, and Usenet peering are part of the product definition in IDEA.md."}},
			{Title: "Project", Text: "usenexus is maintained by webappsgo."},
			{Title: "Data attribution", Links: []infoPageLink{{Text: "IP Geolocation by DB-IP", URL: "https://db-ip.com/"}}},
		},
	}
	if content := a.operatorHTML(r, "about"); content != "" {
		page.Sections = append(page.Sections, infoPageSection{Title: "Additional information", HTML: content})
	}
	return page
}

func (a *App) help(w http.ResponseWriter, r *http.Request) {
	language := requestLanguage(r)
	links := make([]infoPageLink, 0)
	for _, page := range a.registeredHubPages("/server/help") {
		links = append(links, infoPageLink{Text: page.TitleKey, URL: page.Path})
	}
	page := infoPageData{
		Title:       "usenexus help",
		Description: "Help for using the usenexus shared NNTP and mailing-list archive.",
		Sections: []infoPageSection{
			{Title: "Help", HTML: renderSafeMarkdown(a.helpMarkdown(language))},
			pwaFeaturesSection(language),
			pwaInstallSection(language),
			{Title: "More help", Links: links},
		},
	}
	writeInfoPage(w, r, translateInfoPageData(language, a.configSnapshot().Server.APIVersion, page), a)
}

func (a *App) helpJSON(w http.ResponseWriter, r *http.Request) {
	language := requestLanguage(r)
	pages := make([]map[string]string, 0)
	for _, page := range a.registeredHubPages("/server/help") {
		pages = append(pages, map[string]string{
			"title":       translateServerPageText(language, page.TitleKey),
			"description": translateServerPageText(language, page.DescriptionKey),
			"path":        page.Path,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"title":   translateServerPageText(language, "usenexus help"),
		"content": a.helpMarkdown(language),
		"format":  "markdown",
		"pages":   pages,
	}})
}

func (a *App) helpMarkdown(language string) string {
	content := a.configSnapshot().Server.Pages.Help.Content
	if value := strings.TrimSpace(content[language]); value != "" {
		return value
	}
	if value := strings.TrimSpace(content["default"]); value != "" {
		return value
	}
	return "# usenexus help\n\nusenexus connects NNTP newsgroups and email lists through a shared article archive. Browse public groups at /groups, inspect recent posts at /groups/{group}/articles, and retrieve an article by its Message-ID at /articles/{message_id}.\n\nThe HTTP API is documented at /server/docs/swagger."
}

func (a *App) privacy(w http.ResponseWriter, r *http.Request) {
	privacy := a.configSnapshot().Server.Privacy
	language := requestLanguage(r)
	sharing := make([]string, 0, len(privacy.Data.Sharing))
	for _, item := range privacy.Data.Sharing {
		sharing = append(sharing, item.Condition+": "+item.When+" — "+item.Data)
	}
	if len(sharing) == 0 {
		sharing = append(sharing, "Data is shared only with services described by this deployment's configured integrations.")
	}
	storage := "Personal information is stored on this server."
	if !privacy.Data.StoredOnServer {
		storage = "Personal information may be stored by third-party service providers."
	}
	sale := "Your data is never sold to third parties."
	usage := []string{"Provide account access and the Usenet and mailing-list bridge.", "Protect accounts and the service from abuse.", "Deliver account verification and password-reset email through the configured relay, when enabled."}
	if privacy.Data.Sold {
		sale = "Your data may be shared with or sold to third parties as described by this deployment."
		usage = []string{"Provide account access and the Usenet and mailing-list bridge.", "Data may be used or shared as described by this deployment's privacy settings."}
	}
	analyticsDescription := privacy.Cookies.Analytics.Description
	if privacy.Data.Sold {
		analyticsDescription += " " + privacy.Cookies.Analytics.DescriptionSuffixSold
	} else {
		analyticsDescription += " " + privacy.Cookies.Analytics.DescriptionSuffixNotSold
	}
	cookieItems := []string{
		i18n.TranslateFormat(language, "server_pages.essential_always_enabled_description", map[string]string{"description": privacy.Cookies.Essential.Description}),
		i18n.TranslateFormat(language, "server_pages.preferences_enabled_enabled_description", map[string]string{"enabled": fmt.Sprint(privacy.Cookies.Preferences.Enabled), "description": privacy.Cookies.Preferences.Description}),
		i18n.TranslateFormat(language, "server_pages.analytics_enabled_enabled_description", map[string]string{"enabled": fmt.Sprint(privacy.Cookies.Analytics.Enabled), "description": strings.TrimSpace(analyticsDescription)}),
	}
	thirdParty := []string{"No additional third-party services are declared by this deployment."}
	if len(privacy.ThirdParty.Services) > 0 {
		thirdParty = nil
		for _, service := range privacy.ThirdParty.Services {
			thirdParty = append(thirdParty, i18n.TranslateFormat(language, "server_pages.third_party_service_service_purpose_data_sent_data_policy_policy", map[string]string{"service": service.Name, "purpose": service.Purpose, "data": service.DataSent, "policy": service.PolicyURL}))
		}
	}
	sections := []infoPageSection{
		{Title: "Data collection", Text: "The service stores account usernames, email addresses, and securely hashed passwords. It also processes session and security information and public messages submitted to newsgroups."},
		{Title: "Data use", Items: usage},
		{Title: "Data security", Text: "Passwords are stored as secure hashes. Session cookies are protected with HTTP-only and SameSite attributes, and security-sensitive forms use CSRF tokens."},
		{Title: "Data storage", Text: translateServerPageText(language, storage) + " " + translateServerPageText(language, sale)},
		{Title: "Data sharing", Items: sharing},
		{Title: "Data retention", Text: privacy.Retention.Period},
		{Title: "Your choices", Items: []string{i18n.TranslateFormat(language, "server_pages.data_export_available_available", map[string]string{"available": fmt.Sprint(privacy.Retention.ExportAvailable)}), i18n.TranslateFormat(language, "server_pages.account_deletion_available_available", map[string]string{"available": fmt.Sprint(privacy.Retention.DeletionAvailable)}), "Contact the operator through the security and privacy reporting information at /server/security."}},
		{Title: "Cookies", Items: cookieItems},
		{Title: "Third parties", Items: thirdParty},
	}
	if privacy.Data.Sold {
		sections[1].Title = "Data use and sharing"
	}
	if extra := a.operatorHTML(r, "privacy"); extra != "" {
		sections = append(sections, infoPageSection{Title: "Additional privacy information", HTML: extra})
	}
	writeInfoPage(w, r, infoPageData{Title: "Privacy policy", Description: "How this usenexus deployment collects, uses, stores, and shares information.", Sections: sections}, a)
}

func (a *App) privacyJSON(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.configSnapshot().Server.Privacy})
}

func (a *App) terms(w http.ResponseWriter, r *http.Request) {
	if content := a.operatorHTML(r, "terms"); content != "" {
		writeInfoPage(w, r, infoPageData{Title: "Terms of Service", Description: "Terms for using this usenexus service.", Sections: []infoPageSection{{Title: "Terms", HTML: content}}}, a)
		return
	}
	writeInfoPage(w, r, infoPageData{
		Title:       "Terms of Service",
		Description: "Default terms for using this usenexus service. The operator should review and customize these terms for the deployment.",
		Sections: []infoPageSection{
			{Title: "Acceptance", Text: "Using this service means you accept these terms. Stop using it if you do not agree."},
			{Title: "Account terms", Text: "Keep your account credentials secure, provide accurate account information, and notify the operator if you believe your account has been compromised."},
			{Title: "Acceptable use", Text: "Do not use the service unlawfully, abuse other people, bypass rate limits or access controls, or test beyond the security policy at /server/security/policy."},
			{Title: "Content", Text: "You are responsible for content you submit. Public newsgroup posts may be distributed to readers and connected mailing lists."},
			{Title: "Termination", Text: "The operator may suspend or terminate accounts that violate these terms or threaten the service or its users."},
			{Title: "Liability", Text: "The service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use."},
			{Title: "Changes", Text: "These terms may change. The current text on this page applies when it is published."},
			{Title: "Governing law", Text: "These default terms are governed by the laws of the United States, without regard to conflict-of-law rules, unless the operator's customized terms name another jurisdiction."},
		},
	}, a)
}

func (a *App) termsJSON(w http.ResponseWriter, r *http.Request) {
	format, content, usable := a.operatorContentSource(r, "terms")
	if !usable {
		content = i18n.Translate(requestLanguage(r), "server_pages.terms_of_service_using_this_service_means_accepting_these_terms_do_not_use_it_unlawfully_abuse_other_people_or_bypass_rate_limits_or_access_controls_you_are_responsible_for_submitted_content_including_public_newsgroup_posts_the_operator_may_suspend_accounts_that_violate_these_terms_or_threaten_users_or_the_service_the_service_is_provided_as_is_without_warranty_terms_may_change_when_updated_on_this_page_these_default_terms_are_governed_by_united_states_law_unless_the_operator_s_customized_terms_name_another_jurisdiction")
		format = "md"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"title": translateServerPageText(requestLanguage(r), "Terms of Service"), "content": content, "format": publicContentFormat(format)}})
}

func redirectAPITrailingSlash(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/") {
			target := strings.TrimRight(r.URL.EscapedPath(), "/")
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	response := a.buildHealthResponse()
	if response.Status == "maintenance" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	writeHealthHTML(a, w, r, response)
}

func (a *App) healthJSON(w http.ResponseWriter, r *http.Request) {
	response := a.buildHealthResponse()
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/plain") {
		writeHealthText(w, response)
		return
	}
	status := http.StatusOK
	if response.Status == "unhealthy" || response.Status == "maintenance" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, response)
}

func (a *App) metrics(w http.ResponseWriter, r *http.Request) {
	metricsConfig := a.configSnapshot().Server.Metrics
	if !metricsConfig.Enabled {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/metrics") && !metricsConfig.Root.Enabled {
		http.NotFound(w, r)
		return
	}
	service := chi.URLParam(r, "service")
	if service == "" {
		switch {
		case strings.HasSuffix(r.URL.Path, "/grafana"):
			service = "grafana"
		case strings.HasSuffix(r.URL.Path, "/loki"):
			service = "loki"
		default:
			service = "prometheus"
		}
	}
	if service != "prometheus" && service != "grafana" && service != "loki" {
		http.NotFound(w, r)
		return
	}
	if !metricsConfig.Auth.AllowUnauthenticated {
		token := metricsConfig.Auth.Tokens[service]
		if token == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	a.refreshMetricsForService(service, w, r)
}

func (a *App) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, a.renderRobotsText(r))
}

func (a *App) sitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	page := 0
	if value := chi.URLParam(r, "sitemapPage"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			http.NotFound(w, r)
			return
		}
		page = parsed
	}
	body, err := a.renderSitemap(r, page)
	if errors.Is(err, errPublicOriginUnavailable) {
		a.warnMissingPublicOrigin(r, "sitemap")
		http.Error(w, "sitemap URL is unavailable", http.StatusServiceUnavailable)
		return
	}
	if errors.Is(err, errSitemapPageNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	_, _ = w.Write(body)
}

func (a *App) apiRoot(w http.ResponseWriter, r *http.Request) {
	groups, err := a.visibleGroups(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"name": "usenexus API", "version": a.configSnapshot().Server.APIVersion, "openapi": "/api/" + a.configSnapshot().Server.APIVersion + "/server/swagger",
		"homepage": map[string]any{"title": "usenexus", "description": "A bridge between Usenet and mailing lists", "groups": a.groupAPIListData(r, groups)},
	}})
}

func (a *App) listGroupsJSON(w http.ResponseWriter, r *http.Request) {
	groups, err := a.visibleGroups(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.groupAPIListData(r, groups), "count": len(groups)})
}

func (a *App) getGroupJSON(w http.ResponseWriter, r *http.Request) {
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && group.Visibility != "public" && !a.hasUserOrAdminSession(r)) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.groupAPIData(r, group)})
}

func (a *App) hasUserOrAdminSession(r *http.Request) bool {
	if _, _, ok := a.currentUser(r); ok {
		return true
	}
	if _, _, ok := a.currentAdmin(r); ok {
		return true
	}
	_, _, ok := a.adminAPIIdentity(r)
	return ok
}

func (a *App) updateGroupJSON(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	name := chi.URLParam(r, "group")
	group, err := a.Store.GroupByName(r.Context(), name)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var input struct {
		Name                 *string   `json:"name"`
		Description          *string   `json:"description"`
		Visibility           *string   `json:"visibility"`
		Posting              *string   `json:"posting_policy"`
		MembershipModerated  *bool     `json:"membership_moderated"`
		NonMemberPolicy      *string   `json:"non_member_policy"`
		Emergency            *bool     `json:"emergency_moderation"`
		NotifyRejections     *bool     `json:"notify_rejections"`
		HoldSenders          *[]string `json:"hold_senders"`
		AcceptSenders        *[]string `json:"accept_senders"`
		RejectSenders        *[]string `json:"reject_senders"`
		DiscardSenders       *[]string `json:"discard_senders"`
		Peering              *bool     `json:"peering_enabled"`
		DefaultMode          *string   `json:"default_delivery_mode"`
		Moderated            *bool     `json:"moderated"`
		ReplyTo              *string   `json:"reply_to"`
		RetentionDays        *int      `json:"retention_days"`
		MaxMessageBytes      *int64    `json:"max_message_bytes"`
		AllowedMIMETypes     *[]string `json:"allowed_mime_types"`
		WelcomeTemplate      *string   `json:"welcome_template"`
		GoodbyeTemplate      *string   `json:"goodbye_template"`
		AutoresponseTemplate *string   `json:"autoresponse_template"`
		AnnouncementOnly     *bool     `json:"announcement_only"`
		HeaderPrefix         *string   `json:"header_prefix"`
		FooterText           *string   `json:"footer_text"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid group update request.")
		return
	}
	if input.Name == nil && input.Description == nil && input.Visibility == nil && input.Posting == nil && input.MembershipModerated == nil && input.NonMemberPolicy == nil && input.Emergency == nil && input.NotifyRejections == nil && input.HoldSenders == nil && input.AcceptSenders == nil && input.RejectSenders == nil && input.DiscardSenders == nil && input.Peering == nil && input.DefaultMode == nil && input.Moderated == nil && input.ReplyTo == nil && input.RetentionDays == nil && input.MaxMessageBytes == nil && input.AllowedMIMETypes == nil && input.WelcomeTemplate == nil && input.GoodbyeTemplate == nil && input.AutoresponseTemplate == nil && input.AnnouncementOnly == nil && input.HeaderPrefix == nil && input.FooterText == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one group setting to update.")
		return
	}
	if input.Name != nil {
		group.Name = strings.ToLower(strings.TrimSpace(*input.Name))
	}
	if input.Description != nil {
		group.Description = strings.TrimSpace(*input.Description)
	}
	if input.Visibility != nil {
		group.Visibility = *input.Visibility
	}
	if input.Posting != nil {
		group.Posting = *input.Posting
	}
	if input.MembershipModerated != nil {
		group.MembershipModerated = *input.MembershipModerated
	}
	if input.NonMemberPolicy != nil {
		group.NonMemberPolicy = *input.NonMemberPolicy
	}
	if input.Emergency != nil {
		group.EmergencyModeration = *input.Emergency
	}
	if input.NotifyRejections != nil {
		group.NotifyRejections = *input.NotifyRejections
	}
	if input.HoldSenders != nil {
		group.HoldSenders = *input.HoldSenders
	}
	if input.AcceptSenders != nil {
		group.AcceptSenders = *input.AcceptSenders
	}
	if input.RejectSenders != nil {
		group.RejectSenders = *input.RejectSenders
	}
	if input.DiscardSenders != nil {
		group.DiscardSenders = *input.DiscardSenders
	}
	if input.Peering != nil {
		group.Peering = *input.Peering
	}
	if input.DefaultMode != nil {
		group.DefaultDeliveryMode = *input.DefaultMode
	}
	if input.Moderated != nil {
		group.Moderated = *input.Moderated
	}
	if input.ReplyTo != nil {
		group.ReplyTo = *input.ReplyTo
	}
	if input.RetentionDays != nil {
		group.RetentionDays = *input.RetentionDays
	}
	if input.MaxMessageBytes != nil {
		group.MaxMessageBytes = *input.MaxMessageBytes
	}
	if input.AllowedMIMETypes != nil {
		group.AllowedMIMETypes = *input.AllowedMIMETypes
	}
	if input.WelcomeTemplate != nil {
		group.WelcomeTemplate = input.WelcomeTemplate
	}
	if input.GoodbyeTemplate != nil {
		group.GoodbyeTemplate = input.GoodbyeTemplate
	}
	if input.AutoresponseTemplate != nil {
		group.AutoresponseTemplate = input.AutoresponseTemplate
	}
	if input.AnnouncementOnly != nil {
		group.AnnouncementOnly = *input.AnnouncementOnly
	}
	if input.HeaderPrefix != nil {
		group.HeaderPrefix = *input.HeaderPrefix
	}
	if input.FooterText != nil {
		group.FooterText = *input.FooterText
	}
	if store.NormalizeGroupSenderRules(&group) != nil || !validGroupName(group.Name) || len(group.Description) > 500 || (group.Visibility != "public" && group.Visibility != "private") || (group.MembershipModerated && group.Visibility != "public") || (group.Posting != "open" && group.Posting != "subscribers_only" && group.Posting != "moderated") || !store.ValidNonMemberPolicy(group.NonMemberPolicy) || !validGroupDeliveryMode(group.DefaultDeliveryMode) || !validGroupMailingSettings(group) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Group settings are invalid.")
		return
	}
	if err := a.Store.UpdateGroup(r.Context(), group); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "group.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "group", "id": group.ID, "name": group.Name}, Result: "success"})
	w.Header().Set("Location", "/api/"+a.configSnapshot().Server.APIVersion+"/groups/"+url.PathEscape(group.Name))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": adminGroupResponse(group)})
}

func (a *App) deleteGroupJSON(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	groupName := chi.URLParam(r, "group")
	group, err := a.Store.GroupByName(r.Context(), groupName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.DeleteGroup(r.Context(), groupName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "group.deleted", Category: "configuration", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "group", "id": group.ID, "name": group.Name}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": "Group deleted successfully."}})
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func (a *App) listArticlesJSON(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "group")
	group, err := a.Store.GroupByName(r.Context(), name)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && group.Visibility != "public" && !a.hasUserOrAdminSession(r)) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	articles, err := a.Store.ListVisibleGroupArticles(r.Context(), name, 100)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": articles, "count": len(articles)})
}

func (a *App) getArticleJSON(w http.ResponseWriter, r *http.Request) {
	article, _, err := a.Store.PublicArticle(r.Context(), decodedURLParam(r, "message_id"))
	if errors.Is(err, sql.ErrNoRows) && a.hasUserOrAdminSession(r) {
		article, _, err = a.Store.VisibleArticle(r.Context(), decodedURLParam(r, "message_id"))
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Article not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": article, "body_available": true})
}

func decodedURLParam(r *http.Request, key string) string {
	value, err := url.PathUnescape(chi.URLParam(r, key))
	if err != nil {
		return ""
	}
	return value
}

func (a *App) createGroupJSON(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Name                 string   `json:"name"`
		Description          string   `json:"description"`
		Visibility           string   `json:"visibility"`
		Posting              string   `json:"posting_policy"`
		MembershipModerated  bool     `json:"membership_moderated"`
		NonMemberPolicy      string   `json:"non_member_policy"`
		Emergency            bool     `json:"emergency_moderation"`
		NotifyRejections     *bool    `json:"notify_rejections"`
		HoldSenders          []string `json:"hold_senders"`
		AcceptSenders        []string `json:"accept_senders"`
		RejectSenders        []string `json:"reject_senders"`
		DiscardSenders       []string `json:"discard_senders"`
		Peering              *bool    `json:"peering_enabled"`
		DefaultMode          string   `json:"default_delivery_mode"`
		Moderated            bool     `json:"moderated"`
		ReplyTo              string   `json:"reply_to"`
		RetentionDays        int      `json:"retention_days"`
		MaxMessageBytes      int64    `json:"max_message_bytes"`
		AllowedMIMETypes     []string `json:"allowed_mime_types"`
		WelcomeTemplate      *string  `json:"welcome_template"`
		GoodbyeTemplate      *string  `json:"goodbye_template"`
		AutoresponseTemplate *string  `json:"autoresponse_template"`
		AnnouncementOnly     bool     `json:"announcement_only"`
		HeaderPrefix         string   `json:"header_prefix"`
		FooterText           string   `json:"footer_text"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid group request.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid group request.")
		return
	}
	if input.DefaultMode == "" {
		input.DefaultMode = "realtime"
	}
	if input.NonMemberPolicy == "" {
		input.NonMemberPolicy = "hold"
	}
	notifyRejections := input.NotifyRejections == nil || *input.NotifyRejections
	group := store.Group{Name: strings.TrimSpace(strings.ToLower(input.Name)), Description: strings.TrimSpace(input.Description), Visibility: input.Visibility, Posting: input.Posting, Moderated: input.Moderated, ReplyTo: input.ReplyTo, RetentionDays: input.RetentionDays, MaxMessageBytes: input.MaxMessageBytes, AllowedMIMETypes: input.AllowedMIMETypes, WelcomeTemplate: input.WelcomeTemplate, GoodbyeTemplate: input.GoodbyeTemplate, AutoresponseTemplate: input.AutoresponseTemplate, AnnouncementOnly: input.AnnouncementOnly, HeaderPrefix: input.HeaderPrefix, FooterText: input.FooterText, MembershipModerated: input.MembershipModerated, NonMemberPolicy: input.NonMemberPolicy, Peering: input.Peering == nil || *input.Peering, DefaultDeliveryMode: input.DefaultMode, EmergencyModeration: input.Emergency, NotifyRejections: notifyRejections, NotifyRejectionsSet: true, HoldSenders: input.HoldSenders, AcceptSenders: input.AcceptSenders, RejectSenders: input.RejectSenders, DiscardSenders: input.DiscardSenders}
	if store.NormalizeGroupSenderRules(&group) != nil || !validGroupName(group.Name) || len(group.Description) > 500 || (group.Visibility != "public" && group.Visibility != "private") || (group.MembershipModerated && group.Visibility != "public") || (group.Posting != "open" && group.Posting != "subscribers_only" && group.Posting != "moderated") || !store.ValidNonMemberPolicy(group.NonMemberPolicy) || !validGroupDeliveryMode(group.DefaultDeliveryMode) || !validGroupMailingSettings(group) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Group settings are invalid.")
		return
	}
	if err := a.Store.CreateGroup(r.Context(), group); err != nil {
		a.internalError(w, r, err)
		return
	}
	group, err := a.Store.GroupByName(r.Context(), group.Name)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "group.created", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "group", "id": group.ID, "name": group.Name}, Result: "success"})
	w.Header().Set("Location", "/api/"+a.configSnapshot().Server.APIVersion+"/groups/"+group.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": adminGroupResponse(group)})
}

func (a *App) openAPI(w http.ResponseWriter, r *http.Request) {
	document, err := a.openAPIDocument()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if serverURL, ok := a.BuildAbsoluteURL(r, ""); ok {
		document["servers"] = []map[string]string{{"url": serverURL}}
	} else {
		delete(document, "servers")
	}
	writeJSON(w, http.StatusOK, document)
}

func (a *App) openAPIDocument() (map[string]any, error) {
	cfg := a.configSnapshot()
	document, err := swaggerapi.Spec(swaggerapi.Config{APIVersion: cfg.Server.APIVersion, AdminPath: cfg.Server.AdminPath, AdminSessionCookie: a.adminSessionCookieName(), UserSessionCookie: a.userSessionCookieName()})
	if err != nil {
		return nil, err
	}
	prefix := "/api/" + cfg.Server.APIVersion
	mounted := make(map[string]map[string]struct{})
	if err := chi.Walk(a.routerSnapshot(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		var path string
		switch {
		case route == prefix:
			path = "/"
		case strings.HasPrefix(route, prefix+"/"):
			path = strings.TrimPrefix(route, prefix)
		case route == "/api/autodiscover" || route == "/api/healthz" || route == "/api/swagger" || route == "/api/graphql" || route == "/api/mcp" || route == "/mcp":
			path = route
		default:
			return nil
		}
		method = strings.ToLower(method)
		if mounted[method] == nil {
			mounted[method] = make(map[string]struct{})
		}
		mounted[method][path] = struct{}{}
		return nil
	}); err != nil {
		return nil, err
	}
	conditions := map[string]bool{
		"server.orgs.enabled":              cfg.Server.Orgs.Enabled,
		"server.metrics.enabled":           cfg.Server.Metrics.Enabled,
		"healthz.root.enabled":             cfg.Healthz.Root.Enabled,
		"server.debug.enabled":             cfg.Server.DebugEnabled,
		"users.enabled":                    cfg.Users.Enabled,
		"LDAP provider list enabled":       hasEnabledLDAPProvider(cfg.Server.Auth.LDAP),
		"LDAP provider {provider} enabled": hasEnabledLDAPProvider(cfg.Server.Auth.LDAP),
	}
	swaggerapi.FilterMounted(document, mounted, conditions)
	return document, nil
}

func (a *App) graphQL(w http.ResponseWriter, r *http.Request) {
	a.graphQLMu.RLock()
	handler := a.graphQLHandler
	a.graphQLMu.RUnlock()
	if handler == nil {
		http.Error(w, "GraphQL is unavailable", http.StatusServiceUnavailable)
		return
	}
	handler.ServeHTTP(w, r)
}

func (a *App) graphQLUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	endpoint := a.BuildURL(r, "/api/"+a.configSnapshot().Server.APIVersion+"/server/graphql")
	theme := preferenceTheme(r)
	language := requestLanguage(r)
	csrf := ensurePreferenceCSRF(w, r, a)
	data := struct {
		Endpoint, Theme, NextTheme, ThemeIcon, CSRFToken string
		PageLang, PageDir, ThemeClass                    string
		TextBrowser                                      bool
		Tracking, TrackingNoscript, ConsentBanner        template.HTML
		AnnouncementBanners, HeaderHTML, FooterHTML      template.HTML
	}{
		Endpoint: endpoint, Theme: theme, NextTheme: nextPreferenceTheme(theme), ThemeIcon: themeIcon(theme), CSRFToken: csrf,
		PageLang: language, PageDir: i18n.Direction(language), ThemeClass: graphqlapi.ThemeClass(theme), TextBrowser: isTextBrowser(r.UserAgent()),
		Tracking: a.trackingScriptMarkup(r), TrackingNoscript: a.trackingNoscriptMarkup(r),
		ConsentBanner: consentBannerHTML([]*App{a}, r, csrf), AnnouncementBanners: announcementBannersHTML([]*App{a}, r, csrf),
		HeaderHTML: infoOperatorHTML([]*App{a}, r, "header"), FooterHTML: infoOperatorHTML([]*App{a}, r, "footer"),
	}
	if err := graphQLPageTemplate.Execute(w, data); err != nil && a.Logger != nil {
		a.Logger.Error("render GraphQL explorer page", "error", err)
	}
}

var graphQLPageTemplate = template.Must(template.New("graphql-explorer").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="{{.ThemeClass}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>{{t .PageLang "GraphQL explorer · usenexus"}}</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
  <link rel="stylesheet" href="/static/css/public.css">
  <link rel="stylesheet" href="/static/vendor/graphiql/graphiql.min.css">
  <link rel="stylesheet" href="/static/css/graphql-theme.css">
  {{.Tracking}}
  {{if not .TextBrowser}}<script defer src="/static/vendor/graphiql/graphiql-vendor.js"></script><script defer src="/static/js/docs-graphql.js"></script>{{end}}
</head>
<body>
  
  <a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a>
  <a class="skip-link" href="#navigation">{{t .PageLang "Skip to navigation"}}</a>
  {{.ConsentBanner}}{{.AnnouncementBanners}}
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}">
  <header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}"><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .PageLang "common.preferences"}}">{{t .PageLang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header>
  <div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">{{t .PageLang "Close menu"}}</label><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label>
  <main id="main-content" class="site-main"><div class="container container-lg">
    <header class="page-header"><h1 class="page-title">{{t .PageLang "GraphQL explorer"}}</h1><p class="page-lead">{{t .PageLang "Run read-only queries against public groups and articles."}}</p></header>
    <section class="section-card" aria-labelledby="graphql-tool-heading"><h2 id="graphql-tool-heading">{{t .PageLang "Query explorer"}}</h2>
      {{if .TextBrowser}}<p>{{t .PageLang "The interactive explorer is unavailable in this text browser. Submit a GET query to receive a JSON response."}} <a href="{{.Endpoint}}">{{t .PageLang "GraphQL endpoint"}}</a></p><form method="get" action="{{.Endpoint}}"><label for="graphql-query">{{t .PageLang "GraphQL query"}}</label><textarea class="input" id="graphql-query" name="query" rows="8" required>{ groups { name description articleHigh articleLow } }</textarea><button class="btn btn-primary" type="submit">{{t .PageLang "Run query"}}</button></form>{{else}}<div id="graphiql" data-endpoint="{{.Endpoint}}" aria-label="{{t .PageLang "GraphiQL interactive query editor"}}"></div>{{end}}
    </section>
    <noscript><section class="section-card" aria-labelledby="graphql-noscript-heading"><h2 id="graphql-noscript-heading">{{t .PageLang "JavaScript is required for the interactive view"}}</h2><p>{{t .PageLang "You can still query the plain GraphQL endpoint and receive JSON."}} <a href="{{.Endpoint}}">{{t .PageLang "GraphQL endpoint"}}</a></p></section></noscript>
  </div></main>
  <footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .PageLang "Footer"}}"><a href="/server/about">{{t .PageLang "About"}}</a><a href="/server/help">{{t .PageLang "Help"}}</a><a href="/server/privacy">{{t .PageLang "Privacy"}}</a><a href="/server/terms">{{t .PageLang "Terms"}}</a><a href="/server/preferences">{{t .PageLang "common.preferences"}}</a></nav><span>usenexus · {{t .PageLang "Self-hosted Usenet and mailing-list bridge"}}</span></footer>
{{.TrackingNoscript}}
</body>
</html>`))

func validGroupName(value string) bool {
	if len(value) < 3 || len(value) > 200 || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	for _, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '-' || char == '_' || char == '+'
		if !valid {
			return false
		}
	}
	return true
}

func validGroupDeliveryMode(value string) bool {
	switch value {
	case "realtime", "digest", "nomail", "announcement":
		return true
	default:
		return false
	}
}

func (a *App) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.Logger.Error("request failed", "request_id", RequestIDFromContext(r.Context()), "method", r.Method, "path", redactedSensitivePath(r.URL.Path), "error", err)
	if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
		writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The request could not be completed.")
		return
	}
	http.Error(w, "The request could not be completed.", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}
