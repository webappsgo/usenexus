package runtime

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/cache"
	commonbanner "github.com/webappsgo/usenexus/src/common/banner"
	"github.com/webappsgo/usenexus/src/common/i18n"
	commonoutput "github.com/webappsgo/usenexus/src/common/output"
	commonterminal "github.com/webappsgo/usenexus/src/common/terminal"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/logdelivery"
	"github.com/webappsgo/usenexus/src/logfile"
	"github.com/webappsgo/usenexus/src/mailauth"
	appmode "github.com/webappsgo/usenexus/src/mode"
	"github.com/webappsgo/usenexus/src/server"
	serverbanner "github.com/webappsgo/usenexus/src/server/banner"
	"github.com/webappsgo/usenexus/src/server/nntp"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/smtp"
	"github.com/webappsgo/usenexus/src/server/store"
	appsignal "github.com/webappsgo/usenexus/src/signal"
	"github.com/webappsgo/usenexus/src/updater"
)

// Options contains the filesystem locations and injectable listeners needed to run the server.
type Options struct {
	ConfigDir              string
	DataDir                string
	DatabasePath           string
	SpoolDir               string
	CacheDir               string
	LogDir                 string
	BackupDir              string
	Version                string
	CommitID               string
	BuildDate              string
	BuildEpoch             string
	Logger                 *slog.Logger
	HTTPListener           net.Listener
	HTTPSListener          net.Listener
	NNTPListener           net.Listener
	NNTPSListener          net.Listener
	SMTPListener           net.Listener
	SMTPSubmissionListener net.Listener
	SMTPSListener          net.Listener
	ManagePrivileges       bool
	StartedElevated        bool
	SystemMode             bool
	Supervised             bool
	SetupTokenOutput       io.Writer
	SetupTokenOutputIsTTY  bool
	ColorOverride          *bool
	RestartSelf            func() error
	OpenStore              func(context.Context, string, string, string) (*store.Store, error)
	UpdateRecovery         *updater.RecoveryResult
}

type smtpProfile struct {
	name     string
	listener net.Listener
	server   *smtp.Server
}

func IsElevated() bool {
	return isElevated()
}

// Run initializes the application and serves HTTP and NNTP until ctx is canceled or a listener fails.
func Run(ctx context.Context, cfg config.Config, options Options) (resultErr error) {
	if cfg.Server.DebugEnabled {
		goruntime.SetBlockProfileRate(cfg.Debug.BlockProfileRate)
		goruntime.SetMutexProfileFraction(cfg.Debug.MutexProfileFraction)
	} else {
		goruntime.SetBlockProfileRate(0)
		goruntime.SetMutexProfileFraction(0)
	}
	defer func() {
		goruntime.SetBlockProfileRate(0)
		goruntime.SetMutexProfileFraction(0)
	}()
	updateAttemptName := updater.UpdateAttemptEnvironmentName(updater.NewClient().ProjectName)
	updateAttempt := os.Getenv(updateAttemptName)
	updateAttemptActive := updateAttempt != "" && updateAttempt == options.Version
	var cancelUpdateAttempt context.CancelFunc
	var updateWatchdogExpired atomic.Bool
	var updateWatchdogMu sync.Mutex
	updateReady := false
	var updateWatchdog *time.Timer
	if updateAttemptActive {
		ctx, cancelUpdateAttempt = context.WithCancel(ctx)
		defer cancelUpdateAttempt()
		updateWatchdog = time.AfterFunc(60*time.Second, func() {
			updateWatchdogMu.Lock()
			defer updateWatchdogMu.Unlock()
			if updateReady {
				return
			}
			updateWatchdogExpired.Store(true)
			cancelUpdateAttempt()
		})
		defer updateWatchdog.Stop()
	}
	var restartAfterShutdown func() error
	defer func() {
		if restartAfterShutdown == nil {
			return
		}
		if err := restartAfterShutdown(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("restart restored server after shutdown: %w", err))
		}
	}()
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = slog.New(commonoutput.LockedHandler{Next: logger.Handler()})
	var logLevel slog.LevelVar
	logLevel.Set(parseConfiguredLogLevel(cfg))
	logger = slog.New(runtimeLevelHandler{next: logger.Handler(), level: &logLevel})
	for _, warning := range cfg.Warnings {
		if strings.HasPrefix(warning, "configuration health degraded:") {
			logger.Error("configuration health degraded", "detail", warning)
			continue
		}
		logger.Warn("invalid configuration value; using default", "detail", warning)
	}
	if options.ConfigDir == "" {
		return errors.New("configuration directory is required")
	}
	if options.DataDir == "" {
		return errors.New("data directory is required")
	}
	if options.LogDir == "" {
		return errors.New("log directory is required")
	}
	if options.DatabasePath == "" {
		return errors.New("database path is required")
	}
	if options.SpoolDir == "" {
		return errors.New("article spool directory is required")
	}
	options.StartedElevated = isElevated()
	options.SystemMode = isSystemMode()
	if options.ManagePrivileges {
		var err error
		options, err = prepareRuntimePrivileges(cfg, options, logger)
		if err != nil {
			return err
		}
	}
	localLogs, err := logfile.NewWithSecrets(options.LogDir, cfg.Server.Logs, logdelivery.SecretValues(cfg))
	if err != nil {
		return fmt.Errorf("configure local log files: %w", err)
	}
	defer func() {
		if closeErr := localLogs.Close(); closeErr != nil {
			logger.Error("close local log files", "error", closeErr)
		}
	}()
	logger = slog.New(localLogs.Handler(logger.Handler()))
	startedAt := time.Now().UTC()
	var runtimePhase atomic.Value
	runtimePhase.Store("starting")
	var databaseState atomic.Pointer[store.Store]
	signalLogger := logger
	ctx, stopSignals := appsignal.NotifyContext(ctx, appsignal.Callbacks{
		ReopenLogs: func() {
			signalLogger.Info("received SIGUSR1; reopening logs", "signal", "SIGUSR1")
			if err := localLogs.Reopen(); err != nil {
				signalLogger.Error("reopen log files", "error", err)
			}
		},
		DumpStatus: func() {
			attributes := []any{"signal", "SIGUSR2", "pid", os.Getpid(), "phase", runtimePhase.Load(), "uptime_seconds", int64(time.Since(startedAt).Seconds()), "version", options.Version}
			if database := databaseState.Load(); database != nil {
				stats := database.Stats(store.ServerOwner)
				attributes = append(attributes, "database_open_connections", stats.OpenConnections, "database_in_use_connections", stats.InUse, "database_idle_connections", stats.Idle, "database_wait_count", stats.WaitCount)
			} else {
				attributes = append(attributes, "database", "initializing")
			}
			signalLogger.Info("runtime status", attributes...)
		},
		Shutdown: func(received os.Signal) {
			runtimePhase.Store("shutting_down")
			signalLogger.Info("received shutdown signal; starting graceful shutdown", "signal", received.String())
		},
	})
	defer stopSignals()
	terminalSize := commonterminal.StartResizeWatcher(ctx)
	if cfg.Server.DebugEnabled {
		logger.Debug("terminal size detected", "columns", terminalSize.Cols, "rows", terminalSize.Rows)
	}
	remoteLogs, err := logdelivery.NewWithSecrets(ctx, cfg.Server.Logs.Remote, options.ConfigDir, logger, logdelivery.SecretValues(cfg))
	if err != nil {
		return fmt.Errorf("configure remote log delivery: %w", err)
	}
	defer remoteLogs.Close()
	logger = slog.New(logdelivery.NewHandler(logger.Handler(), remoteLogs, logdelivery.SecretValues(cfg), cfg.Server.DebugEnabled))
	auditConfig := cfg.Server.Logs.Audit
	auditOptions := audit.Options{Filename: auditConfig.Filename, Secrets: logdelivery.SecretValues(cfg), Group: auditConfig.Group, SystemMode: options.SystemMode, Rotate: auditConfig.Rotate, Keep: auditConfig.Keep, Compress: config.EffectiveAuditLogCompression(cfg.Server.Logs.Defaults.Compress, auditConfig.Compress), Enabled: auditConfig.Enabled, MaskUsernames: auditConfig.MaskUsernames, IncludeUserAgent: auditConfig.IncludeUserAgent, Events: map[string]bool{
		"authentication": auditConfig.Events.Authentication, "configuration": auditConfig.Events.Configuration, "security": auditConfig.Events.Security, "tokens": auditConfig.Events.Tokens, "users": auditConfig.Events.Users, "backup": auditConfig.Events.Backup, "server": auditConfig.Events.Server, "cluster": auditConfig.Events.Cluster, "token_usage": auditConfig.Events.TokenUsage,
	}}
	auditLog, err := audit.OpenWithOptions(options.LogDir, auditOptions, runtimeAuditMirror(localLogs, remoteLogs, &databaseState, &cfg, logger), func(issue audit.IntegrityIssue) {
		if issue.Reason == "chain_initialized_or_reset" {
			logger.Info("audit log chain initialized or reset", "file", issue.File)
			return
		}
		if issue.Reason == "mirror_failed" {
			logger.Error("audit database mirror insert failed", "table", issue.File)
			return
		}
		logger.Error("audit log integrity check failed", "event", "security.audit_chain_broken", "file", issue.File, "line", issue.Line, "reason", issue.Reason)
	})
	if err != nil {
		return err
	}
	if options.UpdateRecovery != nil {
		result := options.UpdateRecovery
		if err := updater.ValidateRecoveryResult(*result); err != nil {
			return err
		}
		if result.Action == "finalized" {
			if err := auditLog.Append(ctx, audit.Entry{Event: "update.installed", Category: "update", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"previous_version": result.PreviousVersion, "version": result.AttemptedVersion}, Result: "success"}); err != nil {
				return fmt.Errorf("record installed update: %w", err)
			}
		} else {
			for _, event := range []audit.Entry{
				{Event: "update.rollback_started", Category: "update", Severity: "warn", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"previous_version": result.PreviousVersion, "attempted_version": result.AttemptedVersion, "failure_stage": result.FailureStage, "reason": result.Reason}, Result: "success", Reason: result.Reason},
				{Event: "update.rolled_back", Category: "update", Severity: "error", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"previous_version": result.PreviousVersion, "attempted_version": result.AttemptedVersion, "failure_stage": result.FailureStage, "reason": result.Reason}, Result: "success", Reason: result.Reason},
			} {
				if err := auditLog.Append(ctx, event); err != nil {
					return fmt.Errorf("record update rollback: %w", err)
				}
			}
		}
	}
	started := false
	defer func() {
		if started {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if appendErr := auditLog.Append(shutdownCtx, audit.Entry{Event: "server.stopped", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"uptime_seconds": int64(time.Since(startedAt).Seconds())}, Result: "success"}); appendErr != nil {
				logger.Error("record server shutdown", "error", appendErr)
			}
			cancel()
		}
		if database := databaseState.Swap(nil); database != nil {
			if closeErr := database.Close(); closeErr != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close application database: %w", closeErr))
			}
		}
		if closeErr := auditLog.Close(); closeErr != nil {
			logger.Error("close audit log", "error", closeErr)
		}
	}()
	peerMaxAge, err := time.ParseDuration(cfg.NNTP.PeerMaxAge)
	if err != nil || peerMaxAge <= 0 {
		return errors.New("nntp.peer_max_age must be a positive duration")
	}
	dataPath := options.DatabasePath
	if cfg.Database.Driver != "sqlite" && cfg.Database.DSN != "" {
		dataPath = options.DatabasePath
	}
	maintenanceIncidentPath := filepath.Join(options.DataDir, ".maintenance-recovery.json")
	priorMaintenanceSince, maintenanceStateErr := readMaintenanceIncident(maintenanceIncidentPath)
	if maintenanceStateErr != nil {
		logger.Error("read prior maintenance incident", "error", maintenanceStateErr)
	}
	databaseDriver, databaseDSN, connectionErr := store.DatabaseConnection(ctx, cfg.Database, options.ConfigDir, dataPath)
	if connectionErr != nil {
		logger.Error("database connection configuration rejected; serving maintenance status", "error", connectionErr)
		databaseDriver = "invalid-database-connection"
	}
	cfg.Database.Driver = databaseDriver
	addr := net.JoinHostPort(strings.Trim(cfg.Server.Address, "[]"), fmt.Sprint(cfg.Server.Port))
	httpListener := options.HTTPListener
	if httpListener == nil {
		httpListener, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("HTTP listener failed: %w", err)
		}
	}
	connectionListener := &connectionCountListener{Listener: httpListener}
	httpListener = connectionListener
	defer func() {
		if err := httpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			resultErr = errors.Join(resultErr, fmt.Errorf("close HTTP listener: %w", err))
		}
	}()
	readTimeout, writeTimeout, idleTimeout := cfg.Server.Limits.Durations()
	recoveryStatus := &databaseRecoveryStatus{since: priorMaintenanceSince, markerPath: maintenanceIncidentPath}
	dispatcher := newSwappableHTTPHandler(databaseStartupMaintenanceHandler(cfg, options.Version, startedAt, recoveryStatus, connectionListener.Active))
	httpManager := newMutableHTTPServer(httpListener, dispatcher, addr, nil, readTimeout, writeTimeout, idleTimeout)
	httpManager.Start()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpManager.Shutdown(shutdownCtx); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("shutdown HTTP listener: %w", err))
		}
	}()
	configPath := filepath.Join(options.ConfigDir, "server.yml")
	var configSyncSnapshot store.ConfigSnapshot
	var secretsSyncSnapshot store.SharedSecretSnapshot
	configSyncSnapshotReady := true
	databaseInitializer := func(initializeCtx context.Context, candidate *store.Store) error {
		if _, err := config.MigrateLegacyAppSecrets(configPath, func(values map[string]string) error {
			return candidate.ImportAppSecretsIfMissing(initializeCtx, values)
		}); err != nil {
			return fmt.Errorf("migrate legacy application secrets: %w", err)
		}
		if err := adoptLegacyInstallationSecret(initializeCtx, candidate, options.ConfigDir); err != nil {
			return fmt.Errorf("migrate legacy installation secret: %w", err)
		}
		if err := candidate.EnsureGeneratedAppSecrets(initializeCtx); err != nil {
			return fmt.Errorf("initialize application secrets: %w", err)
		}
		if !candidate.ConfigSyncEnabled() {
			return nil
		}
		if strings.TrimSpace(cfg.Server.Cluster.ID) == "" {
			return errors.New("server.cluster.id is required when configuration synchronization is enabled")
		}
		var initializeErr error
		configSyncSnapshot, secretsSyncSnapshot, initializeErr = initializeConfigSync(initializeCtx, candidate, configPath, cfg.Server.Cluster.ID)
		if initializeErr != nil {
			return fmt.Errorf("initialize shared configuration: %w", initializeErr)
		}
		debugEnabled := cfg.Server.DebugEnabled
		cfg, initializeErr = config.Load(configPath)
		if initializeErr != nil {
			return fmt.Errorf("load database-synchronized configuration: %w", initializeErr)
		}
		cfg.Server.DebugEnabled = debugEnabled
		return nil
	}
	openStore := options.OpenStore
	if openStore == nil {
		openStore = func(openCtx context.Context, _, _ string, databaseDir string) (*store.Store, error) {
			return store.OpenConfigured(openCtx, cfg, options.ConfigDir, databaseDir)
		}
	}
	db, err := openStoreWithRecovery(ctx, cfg, databaseDSN, dataPath, logger, recoveryStatus, httpManager.Errors(), openStore, databaseInitializer, func(auditCtx context.Context, attempts int) error {
		auditErr := auditLog.Append(auditCtx, audit.Entry{Event: "server.self_healing_exhausted", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"reason": "database_connection", "attempts": attempts}, Result: "failure"})
		sender := startupMaintenanceEmailSender(cfg)
		if notifyErr := notifySelfHealingExhausted(auditCtx, cfg, attempts, sender); notifyErr != nil {
			logger.Error("send database recovery exhaustion notification", "error", notifyErr)
		}
		return auditErr
	})
	if err != nil {
		return err
	}
	if db == nil {
		return nil
	}
	if db.IsDegraded() && db.ConfigSyncEnabled() {
		configSyncSnapshot, err = db.LoadConfigSnapshot(ctx)
		if err != nil {
			logger.Warn("could not read shared configuration mirror; serving the last generated configuration read-only", "error", err)
			configSyncSnapshotReady = false
		} else {
			secretsSyncSnapshot, err = db.LoadSharedSecretSnapshot(ctx)
			if err != nil {
				logger.Warn("could not read shared secrets mirror; serving local secrets read-only", "error", err)
				configSyncSnapshotReady = false
			}
		}
	}
	recoverySnapshot := startupRecoverySnapshot(recoveryStatus)
	maintenanceRecoveryCause, maintenanceRecoveryDuration := maintenanceRecoveryDetails(recoverySnapshot, priorMaintenanceSince, time.Now())
	if maintenanceRecoveryCause != "" {
		logger.Info("database recovered; leaving startup maintenance mode", "attempts", recoverySnapshot.attempts, "cause", maintenanceRecoveryCause)
	}
	databaseState.Store(db)
	if schemaErr := ensureAuditMirrorSchema(ctx, db, db.Dialect()); schemaErr != nil {
		logger.Warn("audit database mirror is unavailable")
	}
	if cfg.Server.OperatorTokenGenerated {
		if err := auditLog.Append(ctx, audit.Entry{Event: "config.secret_generated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "config", "id": "server.token"}, Details: map[string]any{"key": "server.token"}, Result: "success"}); err != nil {
			return fmt.Errorf("record generated operator token: %w", err)
		}
	}

	hasAdmin, err := db.HasAdmin(ctx)
	if err != nil {
		return err
	}
	setupToken, setupPath, setupTokenDisclosure := "", "", ""
	if !hasAdmin {
		setupToken, setupPath, setupTokenDisclosure, err = config.EnsureSetupToken(options.ConfigDir)
		if err != nil {
			return err
		}
	} else {
		var scope string
		setupToken, setupPath, scope, err = config.ReadSetupToken(options.ConfigDir)
		if err != nil {
			return err
		}
		if setupPath != "" && scope == "" {
			if err := config.RemoveSetupToken(options.ConfigDir); err != nil {
				return err
			}
			setupToken, setupPath = "", ""
		}
	}
	installationKey, err := loadInstallationSecret(ctx, db, options.ConfigDir)
	if err != nil {
		return err
	}
	app := server.New(cfg, db, logger, setupToken, setupPath, installationKey)
	app.PanicStackLogger = func(requestID, stack string) {
		_ = localLogs.WriteEvent("error", "ERROR", "panic stack trace", time.Now().UTC(), map[string]any{"request_id": requestID, "stack": stack})
	}
	cacheBackend, cacheErr := cache.New(ctx, cfg.Server.Cache, options.ConfigDir, logger)
	if cacheErr != nil {
		return fmt.Errorf("configure cache: %w", cacheErr)
	}
	cacheBackend.SetDebugLogging(cfg.Server.DebugEnabled && cfg.Debug.LogCache)
	app.SetCacheBackend(cacheBackend)
	defer func() {
		if closeErr := app.CloseCache(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close cache: %w", closeErr))
		}
	}()
	app.SetActiveConnectionCount(connectionListener.Active)
	if db.ConfigSyncEnabled() {
		unregisterSecrets := config.RegisterSharedSecretWriter(configPath, func(_ string, _, current []byte) error {
			if db.IsDegraded() {
				return errors.New("shared secrets cannot be changed while the remote database is degraded")
			}
			writeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			plain, err := config.SharedSecretValuesFromData(current)
			if err != nil {
				return err
			}
			baseline, err := db.LoadSharedSecretSnapshot(writeCtx)
			if err != nil {
				return err
			}
			baselinePlain, err := config.DecryptSharedSecretValuesLocked(configPath, sharedSecretSnapshotValues(baseline))
			if err != nil {
				return err
			}
			updates := make(map[string]string)
			deletes := make([]string, 0)
			for key, value := range plain {
				if baselinePlain[key] != value {
					updates[key] = value
				}
			}
			for key := range baselinePlain {
				if _, exists := plain[key]; !exists {
					deletes = append(deletes, key)
				}
			}
			encrypted, err := config.EncryptSharedSecretValuesLocked(configPath, updates)
			if err != nil {
				return err
			}
			if err := db.WriteSharedSecretChanges(writeCtx, baseline, encrypted, deletes, cfg.Server.Cluster.ID); err != nil {
				return err
			}
			for key := range encrypted {
				writeSharedSecretAudit(writeCtx, auditLog.Append, cfg.Server.Cluster.ID, key, logger)
			}
			for _, key := range deletes {
				writeSharedSecretAudit(writeCtx, auditLog.Append, cfg.Server.Cluster.ID, key, logger)
			}
			return nil
		})
		defer unregisterSecrets()
		unregister := config.RegisterSharedAreaWriter(configPath, func(_ string, filename string, previous, current []byte) error {
			oldValues := map[string]string{}
			var parseErr error
			if len(previous) > 0 {
				oldValues, parseErr = config.AreaValues(filename, previous)
				if parseErr != nil {
					return parseErr
				}
			}
			newValues, parseErr := config.AreaValues(filename, current)
			if parseErr != nil {
				return parseErr
			}
			writeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return db.WriteConfigArea(writeCtx, oldValues, newValues, "admin")
		})
		defer unregister()
		if configSyncSnapshotReady {
			startConfigSync(ctx, db, configPath, cfg.Server.Cluster.ID, configSyncSnapshot, logger)
			startSharedSecretSync(ctx, db, configPath, cfg.Server.Cluster.ID, secretsSyncSnapshot, logger, auditLog.Append)
		}
	}
	startClusterHeartbeat(ctx, db, configPath, cfg.Server.Cluster.ID, cfg.Server.Cluster.DisplayName, cfg.Server.Cluster.PublicURL, options.Version, options.CommitID, logger)
	app.SetStartedElevated(options.StartedElevated)
	app.SetAuditLogger(auditLog)
	app.SetLokiStatusProvider(func() map[string]any {
		status := remoteLogs.LokiStatus()
		return map[string]any{
			"enabled": status.Enabled, "state": status.State, "queue_depth": status.QueueDepth,
			"last_success_at": status.LastSuccessAt, "last_failure_code": status.LastFailureCode,
		}
	})
	app.SetRemoteLogDroppedProvider(remoteLogs.DroppedEvents)
	app.SetBuildMetadata(options.Version, options.CommitID, options.BuildDate)
	app.SetEmailTemplateDir(options.ConfigDir)
	app.SetSMTPConfigPath(filepath.Join(options.ConfigDir, "server.yml"))
	app.SetBackupOptions(filepath.Join(options.ConfigDir, "server.yml"), options.BackupDir, options.DataDir)
	app.SetArticleSpoolDir(options.SpoolDir)
	app.SetLogDir(options.LogDir)
	if err := app.RecoverInstallationSecretRotation(ctx, auditLog.Append); err != nil {
		return fmt.Errorf("recover installation secret rotation: %w", err)
	}
	if err := app.RecoverEncryptionKeyRotation(ctx, auditLog.Append); err != nil {
		return fmt.Errorf("recover encryption key rotation: %w", err)
	}
	defer func() {
		if err := app.CloseGeoIP(); err != nil {
			logger.Warn("close GeoIP databases", "error", err)
		}
	}()
	if err := app.StartOverlays(ctx, options.ConfigDir, options.DataDir, options.LogDir); err != nil {
		if closeErr := app.CloseOverlays(); closeErr != nil {
			logger.Warn("close overlays after startup failure", "error", closeErr)
		}
		return fmt.Errorf("start overlay listeners: %w", err)
	}
	defer func() {
		if err := app.CloseOverlays(); err != nil {
			logger.Warn("close overlays", "error", err)
		}
	}()
	if err := app.ConfigureBlocklists(options.DataDir); err != nil {
		logger.Warn("blocklist service is unavailable; requests will fail open", "error", err)
	}
	smtpOutConfig := cfg.Server.Notifications.Email.SMTP
	if smtpOutConfig.Host == "" {
		candidates := smtpHostCandidates(ctx, cfg.Server.FQDN)
		base := service.SMTPConfig{TLS: "auto", FQDN: smtpFQDN(cfg.Server.FQDN)}
		ports := []int{25, 465, 587}
		detected, ok := service.DetectSMTP(ctx, base, candidates, ports)
		if ok {
			smtpOutConfig.Host = detected.Host
			smtpOutConfig.Port = detected.Port
			cfg.Server.Notifications.Email.SMTP = smtpOutConfig
			logger.Info("detected outbound SMTP relay", "host", detected.Host, "port", detected.Port)
		} else {
			logger.Warn("no outbound SMTP relay detected; email features disabled")
		}
	}
	if smtpOutConfig.Host != "" {
		fqdn := smtpFQDN(cfg.Server.FQDN)
		fromEmail := cfg.Server.Notifications.Email.From.Email
		if fromEmail == "" {
			fromEmail = "no-reply@" + fqdn
		}
		sender := service.EmailSender{Config: service.SMTPConfig{Host: smtpOutConfig.Host, Port: smtpOutConfig.Port, Username: smtpOutConfig.Username, Password: smtpOutConfig.Password, TLS: smtpOutConfig.TLS, FromName: cfg.Server.Notifications.Email.From.Name, FromEmail: fromEmail, FQDN: fqdn}}
		keys, keyErr := app.LoadActiveDKIMSigningKeys(ctx)
		if keyErr != nil {
			logger.Error("load DKIM signing keys; outbound email disabled", "error", keyErr)
		} else if err := sender.Test(ctx); err != nil {
			logger.Warn("outbound SMTP unavailable; email features disabled", "host", smtpOutConfig.Host, "port", smtpOutConfig.Port, "error", err)
		} else {
			sender.DKIMKeys = keys
			app.EmailSender = sender
		}
	}
	app.UpdateConfig(func(current *config.Config) {
		current.Server.Notifications.Email.SMTP = smtpOutConfig
		if app.EmailSender == nil {
			current.Users.RequireEmailVerification = false
		}
	})
	db.SetMirrorEventHandler(app.HandleDatabaseMirrorEvent)
	dummyUserPasswordHash, err := service.HashPassword("not-a-valid-usenexus-user-password")
	if err != nil {
		return fmt.Errorf("prepare user credential verification: %w", err)
	}

	httpsListener := options.HTTPSListener
	var httpsManager *mutableHTTPServer
	if cfg.Server.HTTPSPort > 0 && app.DomainTLSConfig() != nil {
		if cfg.Server.HTTPSPort == cfg.Server.Port && cfg.Server.Port > 0 {
			return errors.New("server.https_port must differ from server.port")
		}
		httpsAddr := net.JoinHostPort(strings.Trim(cfg.Server.Address, "[]"), fmt.Sprint(cfg.Server.HTTPSPort))
		if httpsListener == nil {
			listener, listenErr := net.Listen("tcp", httpsAddr)
			if listenErr != nil {
				logger.Error("HTTPS listener disabled", "address", httpsAddr, "error", listenErr)
			} else {
				httpsListener = listener
			}
		}
		if httpsListener != nil {
			httpsListener = app.TrackListener(tls.NewListener(httpsListener, app.DomainTLSConfig()))
			defer func() {
				if err := httpsListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					resultErr = errors.Join(resultErr, fmt.Errorf("close HTTPS listener: %w", err))
				}
			}()
			httpsManager = newMutableHTTPServer(httpsListener, app.Handler(), httpsAddr, app.DomainTLSConfig(), readTimeout, writeTimeout, idleTimeout)
		}
	}
	httpHandler := app.Handler()
	if httpsListener != nil {
		httpHandler = app.HTTPRedirectHandler(httpHandler)
	}

	serverCtx, cancelServer := context.WithCancel(ctx)
	defer cancelServer()
	blocklistUpdateDone := make(chan struct{})
	if app.HasBlocklists() {
		go func() {
			defer close(blocklistUpdateDone)
			updateCtx, cancel := context.WithTimeout(serverCtx, 15*time.Minute)
			defer cancel()
			if err := app.UpdateMissingBlocklists(updateCtx); err != nil {
				logger.Warn("initial blocklist update failed; previous data remains active", "error", err)
			}
		}()
	} else {
		close(blocklistUpdateDone)
	}
	updateRestart := make(chan struct{}, 1)
	adminRestart := make(chan struct{}, 1)
	adminRestore := make(chan server.RestoreJob, 1)
	if options.Supervised {
		app.SetRestartSignal(adminRestart)
		app.SetRestoreSignal(adminRestore)
	}
	updateClient := updater.NewClient()
	updateCheck := func(updateCtx context.Context) error {
		previousState, hadPreviousState, stateErr := db.ReadUpdateCheckState(updateCtx)
		if stateErr != nil {
			return fmt.Errorf("read previous update check state: %w", stateErr)
		}
		branch, branchErr := updater.NormalizeBranch(cfg.Server.Update.Branch)
		if branchErr != nil {
			return branchErr
		}
		checkCtx, cancel := context.WithTimeout(updateCtx, 2*time.Minute)
		defer cancel()
		release, checkErr := updateClient.CheckScheduledUpdate(checkCtx, options.Version, branch, options.BuildEpoch, cfg.Server.Update.DeferDays, time.Now().UTC())
		if checkErr != nil {
			return checkErr
		}
		latestVersion := options.Version
		available := release != nil
		if available {
			latestVersion = release.TagName
		}
		if saveErr := db.SaveUpdateCheckState(updateCtx, store.UpdateCheckState{Channel: branch, CurrentVersion: options.Version, LatestVersion: latestVersion, Available: available, CheckedAt: time.Now().UTC()}); saveErr != nil {
			return fmt.Errorf("save update check result: %w", saveErr)
		}
		if release == nil {
			return nil
		}
		if !hadPreviousState || !previousState.Available || previousState.LatestVersion != release.TagName {
			app.NotifyUpdateAvailable(updateCtx, options.Version, release.TagName, branch, "usenexus --update yes")
		}
		if !cfg.Server.Update.AutoInstall {
			logger.Info("update available", "version", release.TagName)
			return nil
		}
		if !options.StartedElevated {
			if auditErr := auditLog.Append(updateCtx, audit.Entry{Event: "update.install_skipped", Category: "update", Severity: "warn", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"version": release.TagName}, Result: "success", Reason: "not_elevated"}); auditErr != nil {
				return fmt.Errorf("record skipped update installation: %w", auditErr)
			}
			logger.Info("update available; automatic installation requires elevated startup", "version", release.TagName)
			return nil
		}
		if stageErr := updateClient.Stage(checkCtx, release, options.DataDir); stageErr != nil {
			auditErr := auditLog.Append(updateCtx, audit.Entry{Event: "update.failed", Category: "update", Severity: "error", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"version": release.TagName}, Result: "failure", Reason: stageErr.Error()})
			app.NotifyUpdateFailed(updateCtx, release.TagName)
			if auditErr != nil {
				return fmt.Errorf("stage update: %v; record failure: %w", stageErr, auditErr)
			}
			return stageErr
		}
		if auditErr := auditLog.Append(updateCtx, audit.Entry{Event: "update.staged", Category: "update", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"version": release.TagName}, Result: "success"}); auditErr != nil {
			return fmt.Errorf("record staged update: %w", auditErr)
		}
		app.NotifyUpdateStaged(updateCtx, release.TagName)
		select {
		case updateRestart <- struct{}{}:
		default:
		}
		return nil
	}
	backupTask := func(backupCtx context.Context, taskName string) (resultErr error) {
		if taskName != "backup_daily" && taskName != "backup_hourly" {
			return fmt.Errorf("scheduled backup task %s is not available", taskName)
		}
		temporaryDir, tempErr := backup.NewProjectTempDir("webappsgo", "usenexus")
		if tempErr != nil {
			return tempErr
		}
		defer func() {
			if err := os.RemoveAll(temporaryDir); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove scheduled backup temporary directory: %w", err))
			}
		}()
		backupConfig, configErr := config.Load(filepath.Join(options.ConfigDir, "server.yml"))
		if configErr != nil {
			return fmt.Errorf("load backup settings: %w", configErr)
		}
		result, backupErr := backup.CreateApplicationBackup(backupCtx, backup.ApplicationRequest{
			ConfigDir: options.ConfigDir, DataDir: options.DataDir, BackupDir: options.BackupDir,
			Project: "usenexus", Version: options.Version, CreatedBy: "scheduler", TempDir: temporaryDir,
			Scheduled: true, ScheduledTask: taskName, Config: backupConfig, Store: db,
		})
		if backupErr != nil {
			event := "backup.failed"
			if strings.Contains(backupErr.Error(), "disk usage") || strings.Contains(backupErr.Error(), "free space") {
				event = "backup.skipped_disk_full"
			}
			if auditErr := auditLog.Append(backupCtx, audit.Entry{Event: event, Category: "backup", Severity: "error", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"task": taskName, "error": backupErr.Error()}, Result: "failure"}); auditErr != nil {
				return fmt.Errorf("backup failed: %v; record backup failure: %w", backupErr, auditErr)
			}
			return backupErr
		}
		if result.SkippedIncremental != "" {
			if result.SkippedIncremental == "backup password changed" || result.SkippedIncremental == "no previous full backup exists" {
				logger.Info("incremental backup skipped", "task", taskName, "reason", result.SkippedIncremental)
			} else {
				logger.Warn("incremental backup skipped", "task", taskName, "reason", result.SkippedIncremental)
			}
		}
		if result.Filename == "" {
			return nil
		}
		archiveInfo, statErr := os.Stat(result.Path)
		if statErr != nil {
			return fmt.Errorf("inspect verified scheduled backup: %w", statErr)
		}
		if auditErr := auditLog.Append(backupCtx, audit.Entry{Event: "backup.created", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "backup", "id": result.Filename}, Details: map[string]any{"filename": result.Filename, "size": archiveInfo.Size(), "encrypted": result.Manifest.Encrypted, "verified": true, "created_by": "scheduler"}, Result: "success"}); auditErr != nil {
			return fmt.Errorf("record created backup: %w", auditErr)
		}
		if taskName == "backup_daily" && result.SkippedIncremental == "" {
			incrementalName, nameErr := backup.IncrementalFilename("usenexus", "daily", result.Manifest.Encrypted)
			if nameErr != nil {
				return nameErr
			}
			if auditErr := auditLog.Append(backupCtx, audit.Entry{Event: "backup.daily_updated", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "backup", "id": incrementalName}, Details: map[string]any{"filename": incrementalName}, Result: "success"}); auditErr != nil {
				return fmt.Errorf("record daily incremental update: %w", auditErr)
			}
		}
		if len(result.Pruned) > 0 {
			remaining, listErr := backup.ListBackupFiles(options.BackupDir, "usenexus")
			if listErr != nil {
				return fmt.Errorf("list backups after retention: %w", listErr)
			}
			if auditErr := auditLog.Append(backupCtx, audit.Entry{Event: "backup.retention_cleanup", Category: "backup", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"deleted_files": result.Pruned, "remaining_count": len(remaining)}, Result: "success"}); auditErr != nil {
				return fmt.Errorf("record backup retention cleanup: %w", auditErr)
			}
		}
		logger.Info("scheduled backup created and verified", "filename", result.Filename, "encrypted", result.Manifest.Encrypted)
		return nil
	}
	articleService := &service.ArticleService{Store: db, SpoolDir: options.SpoolDir, MaxEmailBytes: int(cfg.SMTPIn.MaxMessageSize), ServerPath: cfg.Server.FQDN, WebhookAppURL: app.BuildURL(nil, "/"), ProjectVersion: options.Version, PeerMaxAge: peerMaxAge}
	articleService.OnModerationHeld = func(ctx context.Context, notice service.ModerationNotice) error {
		if err := app.NotifyModerationHeld(ctx, notice); err != nil {
			logger.Error("send moderation hold notifications", "message_id", notice.MessageID, "group", notice.GroupName, "error", err)
		}
		return nil
	}
	peerDeliveryWorker := &service.PeerDeliveryWorker{Store: db, InstallationKey: installationKey, Logger: logger, OnDelivered: func() { app.RecordPeerArticle("out") }}
	peerPullWorker := &service.PeerPullWorker{Store: db, Articles: articleService, InstallationKey: installationKey, Logger: logger, OnIngest: func() { app.RecordPeerArticle("in") }}
	peerFeedRun := func(ctx context.Context) error {
		if _, err := peerDeliveryWorker.DeliverBatch(ctx, 250); err != nil {
			return err
		}
		return peerPullWorker.SyncPeers(ctx)
	}
	schedulerCtx := server.WithScheduledPeerFeed(server.WithScheduledBackup(server.WithScheduledUpdateCheck(serverCtx, updateCheck), backupTask), peerFeedRun)
	schedulerCtx = server.WithScheduledBlocklists(schedulerCtx, app.UpdateBlocklists)
	trustedProxyDone := make(chan struct{})
	go func() {
		defer close(trustedProxyDone)
		app.RefreshTrustedProxyNetworks(serverCtx)
	}()
	schedulerDone := make(chan struct{})
	go func() {
		defer close(schedulerDone)
		app.RunScheduler(schedulerCtx)
	}()
	deliveryWorkerDone := make(chan struct{})
	go func() {
		defer close(deliveryWorkerDone)
		(&service.OutboundDeliveryWorker{Store: db, Sender: app.EmailSender, Logger: logger, FQDN: cfg.Server.FQDN, PublicOrigin: app.OutboundArchiveOrigin(), OneClickUnsubscribeURL: app.OneClickUnsubscribeURL}).Run(serverCtx)
	}()
	defer func() {
		cancelServer()
		<-deliveryWorkerDone
		<-schedulerDone
	}()
	httpErr := httpManager.Errors()
	var httpsErr <-chan error
	if httpsManager != nil {
		httpsErr = httpsManager.Errors()
	}
	var nntpListener net.Listener
	var nntpErr chan error
	var smtpListener net.Listener
	var smtpSubmissionListener net.Listener
	var smtpsListener net.Listener
	var smtpErr chan error
	closeSMTPListeners := func() {
		for _, listener := range []net.Listener{smtpListener, smtpSubmissionListener, smtpsListener} {
			if listener != nil {
				_ = listener.Close()
			}
		}
	}
	{
		protocolListeners := make([]net.Listener, 0, 2)
		var protocolTLSConfig *tls.Config
		if cfg.NNTP.Port > 0 {
			address := net.JoinHostPort(strings.Trim(cfg.NNTP.Address, "[]"), fmt.Sprint(cfg.NNTP.Port))
			listener := options.NNTPListener
			if listener == nil {
				listener, err = net.Listen("tcp", address)
			}
			if err != nil {
				logger.Error("NNTP listener disabled", "address", address, "error", err)
				err = nil
			} else if listener != nil {
				protocolListeners = append(protocolListeners, app.TrackListener(app.FilterGeoIPListener(listener)))
			}
		}
		if cfg.Server.SSL.Enabled && (cfg.NNTP.Port > 0 || cfg.NNTP.TLSPort > 0) {
			certPath, keyPath, certErr := nntp.ResolveCertificate(options.ConfigDir, cfg.Server.SSL.Cert, cfg.Server.SSL.Key, cfg.Server.FQDN)
			if certErr != nil {
				logger.Error("NNTPS and STARTTLS disabled", "error", certErr)
			} else if certErr = nntp.ValidateCertificate(certPath, keyPath, cfg.Server.FQDN); certErr != nil {
				logger.Error("NNTPS and STARTTLS disabled", "error", certErr)
			} else {
				protocolTLSConfig = nntp.NewTLSConfig(certPath, keyPath, cfg.Server.FQDN, cfg.Server.SSL.MinVersion)
			}
			if protocolTLSConfig != nil && cfg.NNTP.TLSPort > 0 {
				address := net.JoinHostPort(strings.Trim(cfg.NNTP.Address, "[]"), fmt.Sprint(cfg.NNTP.TLSPort))
				listener := options.NNTPSListener
				if listener == nil {
					listener, err = net.Listen("tcp", address)
				}
				if err != nil {
					logger.Error("NNTPS listener disabled", "address", address, "error", err)
				} else if listener != nil {
					protocolListeners = append(protocolListeners, app.TrackListener(tls.NewListener(app.FilterGeoIPListener(listener), protocolTLSConfig)))
				}
			}
		}
		if len(protocolListeners) > 0 {
			nntpListener, err = nntp.NewMuxListener(protocolListeners...)
			if err != nil {
				closeListeners(protocolListeners)
				logger.Error("NNTP listeners disabled", "error", err)
				nntpListener = nil
			} else {
				defer func() {
					if err := nntpListener.Close(); err != nil {
						resultErr = errors.Join(resultErr, fmt.Errorf("close NNTP listener: %w", err))
					}
				}()
				protocol := &nntp.Server{
					Store:                 db,
					Articles:              articleService,
					FQDN:                  cfg.Server.FQDN,
					Mode:                  cfg.NNTP.Mode,
					RequirePostAuth:       cfg.NNTP.AuthRequiredForPost,
					RequireReadAuth:       cfg.NNTP.AuthRequiredForRead,
					DummyPasswordHash:     dummyUserPasswordHash,
					PeerCredentialKey:     installationKey,
					TLSConfig:             protocolTLSConfig,
					MaxConnections:        cfg.NNTP.MaxConnections,
					MaxConnectionsPerIP:   cfg.NNTP.MaxConnectionsPerIP,
					PeerArticlesPerMinute: cfg.NNTP.PeerArticlesPerMinute,
					PeerBytesPerMinute:    cfg.NNTP.PeerBytesPerMinute,
					OnPeerConnection:      app.RecordPeerConnection,
					OnPeerArticle:         app.RecordPeerArticle,
				}
				nntpErr = make(chan error, 1)
				go func() {
					logger.Info("NNTP listeners starting", "addresses", protocolAddresses(protocolListeners))
					nntpErr <- protocol.Serve(serverCtx, nntpListener)
				}()
			}
		}
	}
	var smtpTLS *tls.Config
	if cfg.Server.SSL.Enabled {
		certPath, keyPath, certErr := nntp.ResolveCertificate(options.ConfigDir, cfg.Server.SSL.Cert, cfg.Server.SSL.Key, cfg.Server.FQDN)
		if certErr == nil {
			certErr = nntp.ValidateCertificate(certPath, keyPath, cfg.Server.FQDN)
		}
		if certErr != nil {
			logger.Warn("SMTP TLS listeners unavailable", "error", certErr)
		} else {
			smtpTLS = nntp.NewTLSConfig(certPath, keyPath, cfg.Server.FQDN, cfg.Server.SSL.MinVersion)
		}
	}
	newSMTPServer := func(requireSTARTTLS, requireAuth, enableAuth, mx bool) *smtp.Server {
		protocol := &smtp.Server{
			Articles: articleService, InboundAuth: &mailauth.Checker{DNS: net.DefaultResolver, Receiver: cfg.Server.FQDN}, FQDN: cfg.Server.FQDN, TLSConfig: smtpTLS,
			HandleCommand: app.HandleSMTPEmailCommand,
			OnArticle: func(ctx context.Context, sender, messageID string, groups []string) {
				app.SendGroupAutoresponses(ctx, sender, messageID, groups)
			},
			RequireSTARTTLS: requireSTARTTLS, RequireAuth: requireAuth,
			MaxMessageSize: cfg.SMTPIn.MaxMessageSize, MaxRecipients: cfg.SMTPIn.MaxRecipients,
			MaxConnections: cfg.SMTPIn.MaxConnections,
		}
		if mx {
			protocol.TrustedNetworks = cfg.SMTPIn.TrustedNetworks
			protocol.TrustedOnly = cfg.SMTPIn.Mode == "trusted_upstream_only"
		}
		if enableAuth {
			protocol.Authenticate = func(ctx context.Context, username, password string) bool {
				user, lookupErr := db.UserByUsername(ctx, username)
				return lookupErr == nil && !user.Suspended && user.Verified && service.VerifyPassword(user.PasswordHash, password)
			}
		}
		return protocol
	}
	smtpProfiles := make([]smtpProfile, 0, 3)
	startSMTPListener := func(name, address string, port int, provided net.Listener, protocol *smtp.Server, implicitTLS bool) net.Listener {
		if port <= 0 {
			return nil
		}
		listener := provided
		if listener == nil {
			var listenErr error
			listener, listenErr = listenSMTPListener(address, port)
			if listenErr != nil {
				logger.Warn(name+" port unavailable", "address", net.JoinHostPort(strings.Trim(address, "[]"), fmt.Sprint(port)), "error", listenErr)
				return nil
			}
		}
		listener = app.FilterGeoIPListener(listener)
		if implicitTLS {
			listener = tls.NewListener(listener, smtpTLS)
		}
		listener = app.TrackListener(listener)
		smtpProfiles = append(smtpProfiles, smtpProfile{name: name, listener: listener, server: protocol})
		return listener
	}
	if cfg.SMTPIn.Enabled {
		mxRequiresTLS := cfg.SMTPIn.RequireSTARTTLS || cfg.SMTPIn.RequireAuth
		if smtpTLS == nil && mxRequiresTLS {
			if options.SMTPListener != nil {
				_ = options.SMTPListener.Close()
			}
			logger.Error("SMTP MX listener disabled because its TLS or authentication requirement cannot be met without a valid certificate")
			app.UpdateConfig(func(current *config.Config) { current.SMTPIn.Port = 0 })
		} else {
			smtpListener = startSMTPListener("SMTP MX", cfg.SMTPIn.Address, cfg.SMTPIn.Port, options.SMTPListener, newSMTPServer(cfg.SMTPIn.RequireSTARTTLS, cfg.SMTPIn.RequireAuth, cfg.SMTPIn.AuthEnabled, true), false)
		}
		if smtpListener == nil && cfg.SMTPIn.Port > 0 && (smtpTLS != nil || !mxRequiresTLS) {
			logger.Error("SMTP MX listener disabled because its configured port is unavailable")
			app.UpdateConfig(func(current *config.Config) { current.SMTPIn.Port = 0 })
		}
	}
	if cfg.SMTPSubmission.Enabled {
		if smtpTLS == nil {
			if options.SMTPSubmissionListener != nil {
				_ = options.SMTPSubmissionListener.Close()
			}
			logger.Warn("SMTP submission listener disabled because a valid TLS certificate is unavailable")
			app.UpdateConfig(func(current *config.Config) { current.SMTPSubmission.Enabled = false })
		} else {
			smtpSubmissionListener = startSMTPListener("SMTP submission", cfg.SMTPSubmission.Address, cfg.SMTPSubmission.Port, options.SMTPSubmissionListener, newSMTPServer(true, true, true, false), false)
			if smtpSubmissionListener == nil {
				app.UpdateConfig(func(current *config.Config) { current.SMTPSubmission.Enabled = false })
			}
		}
	}
	if cfg.SMTPS.Enabled {
		if smtpTLS == nil {
			if options.SMTPSListener != nil {
				_ = options.SMTPSListener.Close()
			}
			logger.Warn("SMTPS listener disabled because a valid TLS certificate is unavailable")
			app.UpdateConfig(func(current *config.Config) { current.SMTPS.Enabled = false })
		} else {
			smtpsListener = startSMTPListener("SMTPS", cfg.SMTPS.Address, cfg.SMTPS.Port, options.SMTPSListener, newSMTPServer(false, true, true, false), true)
			if smtpsListener == nil {
				app.UpdateConfig(func(current *config.Config) { current.SMTPS.Enabled = false })
			}
		}
	}
	if len(smtpProfiles) > 0 {
		smtpErr = make(chan error, len(smtpProfiles))
		for _, profile := range smtpProfiles {
			profile := profile
			go func() {
				logger.Info(profile.name+" listener starting", "address", profile.listener.Addr().String())
				smtpErr <- profile.server.Serve(serverCtx, profile.listener)
			}()
		}
	}
	if err := auditLog.Append(ctx, audit.Entry{Event: "server.started", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"version": options.Version, "mode": cfg.Server.Mode}, Result: "success"}); err != nil {
		return fmt.Errorf("record server startup: %w", err)
	}
	started = true
	runtimePhase.Store("running")
	if options.UpdateRecovery != nil && options.UpdateRecovery.Action == "rolled_back" {
		app.NotifyUpdateRolledBack(ctx, options.UpdateRecovery.PreviousVersion, options.UpdateRecovery.AttemptedVersion, options.UpdateRecovery.FailureStage, options.UpdateRecovery.Reason)
		if err := (updater.Client{}).RemoveWindowsRollbackNotification(options.DataDir, options.UpdateRecovery.AttemptedVersion); err != nil {
			logger.Error("remove Windows update rollback notification marker", "error", err)
		}
	}
	startupOutput := options.SetupTokenOutput
	if startupOutput == nil {
		startupOutput = os.Stdout
	}
	startupBanner := serverbanner.Render(buildServerBanner(logger, app, cfg, options, startedAt, httpListener, httpsListener, nntpListener, smtpProfiles, setupPath, cfg.Server.OperatorTokenGenerated))
	startupBanner.ConfiguredEmoji = cfg.Output.Emoji
	startupBanner.ColorOverride = options.ColorOverride
	startupBanner.ConfiguredColor = cfg.Output.Color
	if err := commonbanner.PrintTo(startupOutput, startupBanner); err != nil {
		return fmt.Errorf("write startup banner: %w", err)
	}
	if setupTokenDisclosure != "" && options.SetupTokenOutputIsTTY {
		if _, err := fmt.Fprintf(startupOutput, "Initial usenexus setup token: %s\n", setupTokenDisclosure); err != nil {
			return fmt.Errorf("write initial setup token: %w", err)
		}
	}
	dispatcher.Set(httpHandler)
	httpManager.Start()
	if httpsManager != nil {
		httpsManager.Start()
	}
	if updateAttemptActive {
		updateWatchdogMu.Lock()
		if updateWatchdogExpired.Load() {
			updateWatchdogMu.Unlock()
			return errors.New("updated server did not become ready within 60 seconds")
		}
		if app.HealthStatus() != "healthy" {
			updateWatchdogMu.Unlock()
			return errors.New("updated server failed its local readiness check")
		}
		if err := (updater.Client{}).WriteReadyMarker(options.DataDir, updateAttempt); err != nil {
			updateWatchdogMu.Unlock()
			return fmt.Errorf("write updated server readiness marker: %w", err)
		}
		updateReady = true
		updateWatchdog.Stop()
		updateWatchdogMu.Unlock()
		logger.Info("updated server passed its local readiness check", "version", updateAttempt)
		if goruntime.GOOS != "windows" || !options.SystemMode {
			markerName := updater.UpdateAttemptEnvironmentName(updater.NewClient().ProjectName)
			if err := os.Unsetenv(markerName); err != nil {
				return fmt.Errorf("clear completed update attempt marker: %w", err)
			}
			executable, err := os.Executable()
			if err != nil {
				return fmt.Errorf("resolve updated executable for finalization: %w", err)
			}
			recovery, err := (updater.NewClient()).RecoverPending(options.DataDir, executable, options.Version)
			if err != nil {
				return fmt.Errorf("finalize ready update: %w", err)
			}
			if recovery.Action == "finalized" {
				if err := auditLog.Append(ctx, audit.Entry{Event: "update.installed", Category: "update", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"previous_version": recovery.PreviousVersion, "version": recovery.AttemptedVersion}, Result: "success"}); err != nil {
					return fmt.Errorf("record installed update: %w", err)
				}
			}
		}
	}
	if maintenanceRecoveryCause != "" {
		if app.EmailSender != nil {
			if notifyErr := notifyMaintenanceRecovered(ctx, cfg, options.ConfigDir, maintenanceRecoveryDuration, maintenanceRecoveryCause, app.HealthStatus(), app.EmailSender, logger); notifyErr != nil {
				logger.Error("send maintenance recovery notification", "error", notifyErr)
			}
		}
		if clearErr := clearMaintenanceIncident(maintenanceIncidentPath); clearErr != nil {
			logger.Error("clear maintenance incident after recovery", "error", clearErr)
		}
	}
	httpConfigWatcherDone := make(chan struct{})
	go func() {
		defer close(httpConfigWatcherDone)
		watchRuntimeHTTPConfig(serverCtx, filepath.Join(options.ConfigDir, "server.yml"), &logLevel, httpManager, httpsManager, logger)
	}()

	for {
		select {
		case <-updateRestart:
			cancelServer()
			if nntpListener != nil {
				_ = nntpListener.Close()
			}
			closeSMTPListeners()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := httpManager.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("graceful HTTP shutdown for staged update: %w", err)
			}
			if httpsManager != nil {
				if err := httpsManager.Shutdown(shutdownCtx); err != nil {
					return fmt.Errorf("graceful HTTPS shutdown for staged update: %w", err)
				}
			}
			if nntpErr != nil {
				select {
				case err := <-nntpErr:
					if err != nil && !errors.Is(err, net.ErrClosed) {
						return fmt.Errorf("graceful NNTP shutdown for staged update: %w", err)
					}
				case <-shutdownCtx.Done():
					return fmt.Errorf("graceful NNTP shutdown for staged update: %w", shutdownCtx.Err())
				}
			}
			if smtpErr != nil {
				if err := waitSMTPListeners(shutdownCtx, len(smtpProfiles), smtpErr); err != nil {
					return fmt.Errorf("graceful SMTP shutdown for staged update: %w", err)
				}
			}
			return &updater.ExitError{Code: 75, Err: errors.New("verified update staged; restart the service to apply it")}
		case restoreJob := <-adminRestore:
			app.SetRestoreMaintenanceMode(true)
			cancelServer()
			if nntpListener != nil {
				_ = nntpListener.Close()
			}
			closeSMTPListeners()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := httpManager.Shutdown(shutdownCtx); err != nil {
				return &updater.ExitError{Code: 75, Err: fmt.Errorf("graceful HTTP shutdown before restore: %w", err)}
			}
			if httpsManager != nil {
				if err := httpsManager.Shutdown(shutdownCtx); err != nil {
					return &updater.ExitError{Code: 75, Err: fmt.Errorf("graceful HTTPS shutdown before restore: %w", err)}
				}
			}
			if nntpErr != nil {
				select {
				case err := <-nntpErr:
					if err != nil && !errors.Is(err, net.ErrClosed) {
						return &updater.ExitError{Code: 75, Err: fmt.Errorf("graceful NNTP shutdown before restore: %w", err)}
					}
				case <-shutdownCtx.Done():
					return &updater.ExitError{Code: 75, Err: fmt.Errorf("graceful NNTP shutdown before restore: %w", shutdownCtx.Err())}
				}
			}
			if smtpErr != nil {
				if err := waitSMTPListeners(shutdownCtx, len(smtpProfiles), smtpErr); err != nil {
					return &updater.ExitError{Code: 75, Err: fmt.Errorf("graceful SMTP shutdown before restore: %w", err)}
				}
			}
			restartSelf := options.RestartSelf
			if restartSelf == nil {
				restartSelf = func() error { return (updater.Client{}).RestartSelf() }
			}
			return runRestoreAfterDrain(shutdownCtx, restoreJob, app.StopSchedulerTasks, func(ctx context.Context) error {
				return waitForRuntimeWorkers(ctx, deliveryWorkerDone, schedulerDone, blocklistUpdateDone, trustedProxyDone, httpConfigWatcherDone)
			}, func() error {
				restartAfterShutdown = restartSelf
				return nil
			})
		case <-adminRestart:
			cancelServer()
			if nntpListener != nil {
				_ = nntpListener.Close()
			}
			closeSMTPListeners()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := httpManager.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("graceful HTTP shutdown for administrator restart: %w", err)
			}
			if httpsManager != nil {
				if err := httpsManager.Shutdown(shutdownCtx); err != nil {
					return fmt.Errorf("graceful HTTPS shutdown for administrator restart: %w", err)
				}
			}
			if nntpErr != nil {
				select {
				case err := <-nntpErr:
					if err != nil && !errors.Is(err, net.ErrClosed) {
						return fmt.Errorf("graceful NNTP shutdown for administrator restart: %w", err)
					}
				case <-shutdownCtx.Done():
					return fmt.Errorf("graceful NNTP shutdown for administrator restart: %w", shutdownCtx.Err())
				}
			}
			if smtpErr != nil {
				if err := waitSMTPListeners(shutdownCtx, len(smtpProfiles), smtpErr); err != nil {
					return fmt.Errorf("graceful SMTP shutdown for administrator restart: %w", err)
				}
			}
			return &updater.ExitError{Code: 75, Err: errors.New("administrator requested a service restart")}
		case err := <-httpErr:
			cancelServer()
			if httpsManager != nil {
				_ = httpsManager.Shutdown(context.Background())
			}
			if !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				if nntpListener != nil {
					_ = nntpListener.Close()
				}
				closeSMTPListeners()
				return fmt.Errorf("HTTP listener failed: %w", err)
			}
			return nil
		case err := <-nntpErr:
			logger.Error("NNTP listener stopped", "error", err)
			if nntpListener != nil {
				_ = nntpListener.Close()
			}
			nntpErr = nil
		case err := <-smtpErr:
			logger.Error("SMTP listener stopped", "error", err)
			closeSMTPListeners()
			if waitErr := waitSMTPListeners(serverCtx, len(smtpProfiles)-1, smtpErr); waitErr != nil && serverCtx.Err() == nil {
				logger.Warn("waiting for SMTP listeners to stop", "error", waitErr)
			}
			smtpErr = nil
		case err := <-httpsErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				logger.Error("HTTPS listener stopped", "error", err)
			}
			if httpsManager != nil {
				_ = httpsManager.Shutdown(context.Background())
			}
			httpsErr = nil
		case <-serverCtx.Done():
			runtimePhase.Store("shutting_down")
			cancelServer()
			if nntpListener != nil {
				_ = nntpListener.Close()
			}
			closeSMTPListeners()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := httpManager.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("graceful HTTP shutdown: %w", err)
			}
			if httpsManager != nil {
				if err := httpsManager.Shutdown(shutdownCtx); err != nil {
					return fmt.Errorf("graceful HTTPS shutdown: %w", err)
				}
			}
			if nntpErr != nil {
				select {
				case err := <-nntpErr:
					if err != nil && !errors.Is(err, net.ErrClosed) {
						return fmt.Errorf("graceful NNTP shutdown: %w", err)
					}
				case <-shutdownCtx.Done():
					return fmt.Errorf("graceful NNTP shutdown: %w", shutdownCtx.Err())
				}
			}
			if smtpErr != nil {
				if err := waitSMTPListeners(shutdownCtx, len(smtpProfiles), smtpErr); err != nil {
					return fmt.Errorf("graceful SMTP shutdown: %w", err)
				}
			}
			if updateWatchdogExpired.Load() {
				return errors.New("updated server did not become ready within 60 seconds")
			}
			return nil
		}
	}
}

func listenSMTPListener(address string, port int) (net.Listener, error) {
	if port <= 0 {
		return nil, nil
	}
	listenAddress := net.JoinHostPort(strings.Trim(address, "[]"), fmt.Sprint(port))
	return net.Listen("tcp", listenAddress)
}

func waitSMTPListeners(ctx context.Context, count int, results <-chan error) error {
	for index := 0; index < count; index++ {
		select {
		case err := <-results:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func ensureAuditMirrorSchema(ctx context.Context, database *store.Store, driver string) error {
	driver = strings.ToLower(driver)
	idColumn := "INTEGER PRIMARY KEY AUTOINCREMENT"
	switch driver {
	case "pgx", "postgres", "pgsql", "postgresql":
		idColumn = "BIGSERIAL PRIMARY KEY"
	case "mysql", "mariadb":
		idColumn = "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY"
	case "sqlserver", "mssql":
		idColumn = "BIGINT IDENTITY(1,1) PRIMARY KEY"
	}
	return database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		createTable := `CREATE TABLE IF NOT EXISTS audit_log (id ` + idColumn + `, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`
		createIndex := `CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at)`
		if driver == "sqlserver" || driver == "mssql" {
			createTable = `IF OBJECT_ID(N'srv_audit_log', N'U') IS NULL CREATE TABLE srv_audit_log (id ` + idColumn + `, actor_id NVARCHAR(450) NOT NULL DEFAULT '', event NVARCHAR(450) NOT NULL, resource_type NVARCHAR(450) NOT NULL DEFAULT '', resource_id NVARCHAR(450) NOT NULL DEFAULT '', details NVARCHAR(MAX) NOT NULL DEFAULT '', created_at DATETIME2 NOT NULL DEFAULT CURRENT_TIMESTAMP)`
			createIndex = `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'idx_audit_log_created') CREATE INDEX idx_audit_log_created ON srv_audit_log(created_at)`
		}
		if driver == "mysql" || driver == "mariadb" {
			createIndex = `CREATE INDEX idx_audit_log_created ON srv_audit_log(created_at)`
		}
		if _, err := tx.ExecContext(ctx, database.Bind(createTable)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, database.Bind(createIndex)); err != nil {
			if (driver == "mysql" || driver == "mariadb") && strings.Contains(strings.ToLower(err.Error()), "duplicate key name") {
				return nil
			}
			return err
		}
		return nil
	})
}

func isMissingAuditMirrorTable(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "undefined table") || strings.Contains(message, "does not exist")
}

func AdoptLegacyAuditMirror(ctx context.Context, database *store.Store) error {
	if err := ensureAuditMirrorSchema(ctx, database, "sqlite"); err != nil {
		return err
	}
	return migrateLegacyAuditMirror(ctx, database)
}

// migrateLegacyAuditMirror is reserved for the explicit one-time data adoption command.
func migrateLegacyAuditMirror(ctx context.Context, database *store.Store) error {
	return database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, actor_id, event, resource_type, resource_id, details, created_at FROM audit_logs ORDER BY created_at, id`)
		if err != nil {
			return err
		}
		type legacyRow struct {
			id, actor, event, category, target, details string
			created                                     time.Time
		}
		legacy := make([]legacyRow, 0)
		for rows.Next() {
			var row legacyRow
			if err := rows.Scan(&row.id, &row.actor, &row.event, &row.category, &row.target, &row.details, &row.created); err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					return fmt.Errorf("close legacy audit mirror rows: %w", closeErr)
				}
				return err
			}
			legacy = append(legacy, row)
		}
		if err := rows.Err(); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return fmt.Errorf("close legacy audit mirror rows: %w", closeErr)
			}
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, row := range legacy {
			var entry audit.Entry
			if err := json.Unmarshal([]byte(row.details), &entry); err != nil {
				entry = audit.Entry{ID: row.id, Actor: audit.Actor{Type: "anonymous"}, Event: row.event, Category: row.category, Result: "success", Details: map[string]any{"legacy_details_unavailable": true}}
			}
			if entry.ID == "" {
				entry.ID = row.id
			}
			if entry.Event == "" {
				entry.Event = row.event
			}
			if entry.Category == "" {
				entry.Category = row.category
			}
			if entry.Actor.Type == "" {
				if row.actor == "" {
					entry.Actor.Type = "system"
				} else {
					entry.Actor.Type = "user"
				}
			}
			if entry.Actor.ID == "" && entry.Actor.Type != "anonymous" && entry.Actor.Type != "system" {
				entry.Actor.ID = row.actor
			}
			if entry.Target == nil && row.target != "" {
				entry.Target = map[string]any{"type": row.category, "id": row.target}
			}
			if entry.Details == nil {
				entry.Details = map[string]any{}
			}
			entry = audit.SanitizeEntry(entry)
			entry.Details["audit_id"] = entry.ID
			entry.Time = row.created.UTC().Format(time.RFC3339Nano)
			var exists int
			if err := tx.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM audit_log WHERE details LIKE ?`), `%"audit_id":"`+entry.ID+`"%`).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				continue
			}
			encoded, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			resourceID := row.target
			if entry.Target != nil {
				if targetID, ok := entry.Target["id"].(string); ok {
					resourceID = targetID
				}
			}
			if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO audit_log (actor_id, event, resource_type, resource_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`), entry.Actor.ID, entry.Event, entry.Category, resourceID, string(encoded), row.created); err != nil {
				return err
			}
		}
		return nil
	})
}

func closeListeners(listeners []net.Listener) {
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func protocolAddresses(listeners []net.Listener) []string {
	addresses := make([]string, 0, len(listeners))
	for _, listener := range listeners {
		addresses = append(addresses, listener.Addr().String())
	}
	return addresses
}

func smtpProfileAddresses(profiles []smtpProfile) []string {
	addresses := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		addresses = append(addresses, profile.listener.Addr().String())
	}
	return addresses
}

func buildServerBanner(logger *slog.Logger, app *server.App, cfg config.Config, options Options, startedAt time.Time, httpListener, httpsListener, nntpListener net.Listener, smtpProfiles []smtpProfile, setupPath string, operatorTokenGenerated bool) serverbanner.ServerBannerInfo {
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = filepath.Base(os.Args[0])
	}
	appMode := appmode.FormatAppModeLabel(cfg.Server.Mode, cfg.Server.DebugEnabled)
	urls := make([]string, 0, 2)
	if httpListener != nil {
		if value := startupURL(app, httpListener, "http"); value != "" {
			urls = append(urls, value)
		}
	}
	if httpsListener != nil {
		if value := startupURL(app, httpsListener, "https"); value != "" {
			urls = append(urls, value)
		}
	}
	onionURL, i2pURL := app.StartupOverlayURLs()
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		location = time.UTC
	}
	if zone := strings.TrimSpace(os.Getenv("TZ")); zone != "" {
		if loaded, err := time.LoadLocation(zone); err == nil {
			location = loaded
		}
	} else if loaded, err := time.LoadLocation("America/New_York"); err == nil {
		location = loaded
	}
	setupURL := ""
	if setupPath != "" {
		if value, ok := app.BuildStartupURL("/server/" + cfg.Server.AdminPath + "/setup"); ok {
			setupURL = value
		}
	}
	_, publicURLResolved := app.BuildStartupURL("/")
	logUnresolvedStartupURL(logger, publicURLResolved)
	adminToken := ""
	if operatorTokenGenerated {
		adminToken = cfg.Server.OperatorToken
	}
	var listenerAddresses []string
	listeners := []net.Listener{httpListener, httpsListener, nntpListener}
	for _, profile := range smtpProfiles {
		listeners = append(listeners, profile.listener)
	}
	for _, listener := range listeners {
		if listener == nil {
			continue
		}
		address, ok := listener.Addr().(*net.TCPAddr)
		if !ok || address.Port < 1 {
			continue
		}
		for _, publicIP := range app.PublicIPAddresses() {
			listenerAddresses = append(listenerAddresses, net.JoinHostPort(publicIP, strconv.Itoa(address.Port)))
		}
	}
	return serverbanner.ServerBannerInfo{
		AppName: appName, Version: options.Version, AppMode: appMode,
		StartupDatetime: i18n.FormatTimeInZone(startedAt, cfg.Server.I18N.DefaultLanguage, location),
		RunningAs:       effectiveIdentity(), ListenerAddresses: listenerAddresses,
		URLs: urls, OnionURL: onionURL, I2PURL: i2pURL, SMTPAddresses: smtpProfileAddresses(smtpProfiles),
		AdminToken: adminToken, SetupURL: setupURL, Lang: cfg.Server.I18N.DefaultLanguage,
	}
}

func logUnresolvedStartupURL(logger *slog.Logger, resolved bool) {
	if logger != nil && !resolved {
		logger.Warn("public FQDN could not be resolved; set DOMAIN to configure the public hostname")
	}
}

func startupURL(app *server.App, listener net.Listener, scheme string) string {
	value, resolved := app.BuildStartupURL("/")
	if !resolved {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	parsed.Scheme = scheme
	if address, ok := listener.Addr().(*net.TCPAddr); ok && address.Port > 0 {
		port := strconv.Itoa(address.Port)
		if parsed.Scheme == "http" && port == "80" || parsed.Scheme == "https" && port == "443" {
			host := parsed.Hostname()
			if parsedIP := net.ParseIP(host); parsedIP != nil && parsedIP.To4() == nil {
				host = "[" + host + "]"
			}
			parsed.Host = host
		} else {
			parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
		}
	}
	return strings.TrimRight(parsed.String(), "/")
}

type runtimeLevelHandler struct {
	next  slog.Handler
	level *slog.LevelVar
}

func (h runtimeLevelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level.Level() && h.next.Enabled(ctx, level)
}

func (h runtimeLevelHandler) Handle(ctx context.Context, record slog.Record) error {
	return h.next.Handle(ctx, record)
}

func (h runtimeLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return runtimeLevelHandler{next: h.next.WithAttrs(attrs), level: h.level}
}

func (h runtimeLevelHandler) WithGroup(name string) slog.Handler {
	return runtimeLevelHandler{next: h.next.WithGroup(name), level: h.level}
}

func parseConfiguredLogLevel(cfg config.Config) slog.Level {
	switch config.EffectiveLogLevel(cfg.Server.Logs.Level, cfg.Server.Mode) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

type acceptedConnQueue struct {
	mu      sync.Mutex
	conns   []net.Conn
	notify  chan struct{}
	done    chan struct{}
	closed  bool
	failure error
	next    *acceptedConnQueue
	address net.Addr
}

func newAcceptedConnQueue(address net.Addr) *acceptedConnQueue {
	return &acceptedConnQueue{notify: make(chan struct{}, 1), done: make(chan struct{}), address: address}
}

func (q *acceptedConnQueue) enqueue(connection net.Conn) {
	q.mu.Lock()
	if q.closed {
		next := q.next
		q.mu.Unlock()
		if next != nil {
			next.enqueue(connection)
		} else {
			_ = connection.Close()
		}
		return
	}
	q.conns = append(q.conns, connection)
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *acceptedConnQueue) closeAndTransfer(next *acceptedConnQueue) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	q.next = next
	pending := q.conns
	q.conns = nil
	close(q.done)
	q.mu.Unlock()
	for _, connection := range pending {
		if next == nil {
			_ = connection.Close()
		} else {
			next.enqueue(connection)
		}
	}
}

func (q *acceptedConnQueue) close() { q.closeAndTransfer(nil) }

func (q *acceptedConnQueue) closeWithError(err error) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	q.failure = err
	close(q.done)
	q.mu.Unlock()
}

type queuedConnListener struct{ queue *acceptedConnQueue }

func (l queuedConnListener) Accept() (net.Conn, error) {
	for {
		l.queue.mu.Lock()
		if len(l.queue.conns) > 0 {
			connection := l.queue.conns[0]
			l.queue.conns[0] = nil
			l.queue.conns = l.queue.conns[1:]
			l.queue.mu.Unlock()
			return connection, nil
		}
		closed := l.queue.closed
		failure := l.queue.failure
		l.queue.mu.Unlock()
		if closed {
			if failure != nil {
				return nil, failure
			}
			return nil, net.ErrClosed
		}
		select {
		case <-l.queue.notify:
		case <-l.queue.done:
			continue
		}
	}
}

func (l queuedConnListener) Close() error   { l.queue.close(); return nil }
func (l queuedConnListener) Addr() net.Addr { return l.queue.address }

type runtimeListenerMux struct {
	listener net.Listener
	mu       sync.Mutex
	active   *acceptedConnQueue
	failure  error
	done     chan struct{}
	close    sync.Once
}

func newRuntimeListenerMux(listener net.Listener) *runtimeListenerMux {
	mux := &runtimeListenerMux{listener: listener, done: make(chan struct{})}
	go mux.acceptLoop()
	return mux
}

func (m *runtimeListenerMux) activate(queue *acceptedConnQueue) {
	m.mu.Lock()
	old := m.active
	m.active = queue
	failure := m.failure
	m.mu.Unlock()
	if failure != nil {
		queue.closeWithError(failure)
	}
	if old != nil && old != queue {
		old.closeAndTransfer(queue)
	}
}

func (m *runtimeListenerMux) acceptLoop() {
	for {
		connection, err := m.listener.Accept()
		if err != nil {
			select {
			case <-m.done:
				return
			default:
			}
			m.mu.Lock()
			active := m.active
			m.failure = err
			m.mu.Unlock()
			if active != nil {
				active.closeWithError(err)
			}
			return
		}
		m.mu.Lock()
		active := m.active
		m.mu.Unlock()
		if active == nil {
			_ = connection.Close()
		} else {
			active.enqueue(connection)
		}
	}
}

func (m *runtimeListenerMux) shutdown() {
	m.close.Do(func() {
		close(m.done)
		m.mu.Lock()
		active := m.active
		m.active = nil
		m.mu.Unlock()
		if active != nil {
			active.close()
		}
		_ = m.listener.Close()
	})
}

type mutableHTTPServer struct {
	mu           sync.Mutex
	mux          *runtimeListenerMux
	addr         string
	handler      http.Handler
	tlsConfig    *tls.Config
	readTimeout  time.Duration
	writeTimeout time.Duration
	idleTimeout  time.Duration
	server       *http.Server
	errors       chan error
	wg           sync.WaitGroup
	closed       bool
}

func newMutableHTTPServer(listener net.Listener, handler http.Handler, address string, tlsConfig *tls.Config, readTimeout, writeTimeout, idleTimeout time.Duration) *mutableHTTPServer {
	return &mutableHTTPServer{mux: newRuntimeListenerMux(listener), addr: address, handler: handler, tlsConfig: tlsConfig, readTimeout: readTimeout, writeTimeout: writeTimeout, idleTimeout: idleTimeout, errors: make(chan error, 1)}
}

func (m *mutableHTTPServer) Errors() <-chan error { return m.errors }

func (m *mutableHTTPServer) makeServer() *http.Server {
	return &http.Server{Addr: m.addr, Handler: m.handler, TLSConfig: m.tlsConfig, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: m.readTimeout, WriteTimeout: m.writeTimeout, IdleTimeout: m.idleTimeout, MaxHeaderBytes: 1 << 20}
}

func (m *mutableHTTPServer) startServerLocked(server *http.Server, queue *acceptedConnQueue) {
	m.server = server
	m.mux.activate(queue)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		err := server.Serve(queuedConnListener{queue: queue})
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			select {
			case m.errors <- err:
			default:
			}
		}
	}()
}

func (m *mutableHTTPServer) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.server != nil {
		return
	}
	queue := newAcceptedConnQueue(m.mux.listener.Addr())
	m.startServerLocked(m.makeServer(), queue)
}

func (m *mutableHTTPServer) Reconfigure(ctx context.Context, readTimeout, writeTimeout, idleTimeout time.Duration) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return net.ErrClosed
	}
	if m.server == nil {
		m.readTimeout, m.writeTimeout, m.idleTimeout = readTimeout, writeTimeout, idleTimeout
		m.mu.Unlock()
		return nil
	}
	if m.readTimeout == readTimeout && m.writeTimeout == writeTimeout && m.idleTimeout == idleTimeout {
		m.mu.Unlock()
		return nil
	}
	old := m.server
	m.readTimeout, m.writeTimeout, m.idleTimeout = readTimeout, writeTimeout, idleTimeout
	queue := newAcceptedConnQueue(m.mux.listener.Addr())
	m.startServerLocked(m.makeServer(), queue)
	m.mu.Unlock()
	return old.Shutdown(ctx)
}

func (m *mutableHTTPServer) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	current := m.server
	m.mu.Unlock()
	m.mux.shutdown()
	var err error
	if current != nil {
		err = current.Shutdown(ctx)
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	return err
}

func runtimeConfigFingerprint(configPath string) string {
	root := filepath.Dir(configPath)
	var entries []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && filepath.Base(path) != "server.d" {
				return filepath.SkipDir
			}
			return nil
		}
		if path != configPath && filepath.Dir(path) != filepath.Join(root, "server.d") {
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

func watchRuntimeHTTPConfig(ctx context.Context, configPath string, level *slog.LevelVar, httpServer, httpsServer *mutableHTTPServer, logger *slog.Logger) {
	lastFingerprint := runtimeConfigFingerprint(configPath)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fingerprint := runtimeConfigFingerprint(configPath)
			if fingerprint == "" || fingerprint == lastFingerprint {
				continue
			}
			cfg, err := config.Load(configPath)
			if err != nil {
				logger.Warn("reload runtime HTTP settings failed", "error_type", fmt.Sprintf("%T", err))
				continue
			}
			level.Set(parseConfiguredLogLevel(cfg))
			readTimeout, writeTimeout, idleTimeout := cfg.Server.Limits.Durations()
			applyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = httpServer.Reconfigure(applyCtx, readTimeout, writeTimeout, idleTimeout)
			if err == nil && httpsServer != nil {
				err = httpsServer.Reconfigure(applyCtx, readTimeout, writeTimeout, idleTimeout)
			}
			cancel()
			if err != nil {
				logger.Warn("apply runtime HTTP settings failed", "error_type", fmt.Sprintf("%T", err))
				continue
			}
			lastFingerprint = fingerprint
		}
	}
}
