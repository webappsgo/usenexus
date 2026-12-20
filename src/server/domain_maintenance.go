package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/nntp"
	"github.com/webappsgo/usenexus/src/server/scheduler"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type scheduledTask struct {
	name   string
	typeID string
	run    func(context.Context) error
}

type scheduledUpdateCheckKey struct{}
type scheduledBackupKey struct{}
type scheduledPeerFeedKey struct{}
type scheduledBlocklistsKey struct{}

// WithScheduledUpdateCheck connects the runtime update service to the scheduler.
func WithScheduledUpdateCheck(ctx context.Context, check func(context.Context) error) context.Context {
	return context.WithValue(ctx, scheduledUpdateCheckKey{}, check)
}

func scheduledUpdateCheck(ctx context.Context) func(context.Context) error {
	check, _ := ctx.Value(scheduledUpdateCheckKey{}).(func(context.Context) error)
	return check
}

// WithScheduledBackup connects application backup creation to scheduled tasks.
func WithScheduledBackup(ctx context.Context, run func(context.Context, string) error) context.Context {
	return context.WithValue(ctx, scheduledBackupKey{}, run)
}

func scheduledBackup(ctx context.Context) func(context.Context, string) error {
	run, _ := ctx.Value(scheduledBackupKey{}).(func(context.Context, string) error)
	return run
}

// WithScheduledPeerFeed connects peer delivery and pull workers to the scheduler.
func WithScheduledPeerFeed(ctx context.Context, run func(context.Context) error) context.Context {
	return context.WithValue(ctx, scheduledPeerFeedKey{}, run)
}

func scheduledPeerFeed(ctx context.Context) func(context.Context) error {
	run, _ := ctx.Value(scheduledPeerFeedKey{}).(func(context.Context) error)
	return run
}

// WithScheduledBlocklists connects shared blocklist updates to the scheduler.
func WithScheduledBlocklists(ctx context.Context, run func(context.Context) error) context.Context {
	return context.WithValue(ctx, scheduledBlocklistsKey{}, run)
}

func scheduledBlocklists(ctx context.Context) func(context.Context) error {
	run, _ := ctx.Value(scheduledBlocklistsKey{}).(func(context.Context) error)
	return run
}

func schedulerStateID(task scheduledTask, nodeID string) string {
	if task.typeID == "local" {
		return task.name + "@" + nodeID
	}
	return task.name
}

func (a *App) schedulerTaskSettings(name string) (config.SchedulerTaskConfig, bool) {
	a.schedulerConfigMu.RLock()
	defer a.schedulerConfigMu.RUnlock()
	settings, ok := a.configSnapshot().Scheduler.Tasks[name]
	return config.NormalizeSchedulerTaskConfig(settings), ok
}

func (a *App) schedulerTaskSettingsValue(name string) config.SchedulerTaskConfig {
	settings, ok := a.schedulerTaskSettings(name)
	if !ok {
		return config.SchedulerTaskConfig{}
	}
	return settings
}

func (a *App) refreshScheduledTasks(ctx context.Context, location *time.Location, tasks map[string]scheduledTask, nextRuns map[string]time.Time, knownSchedules map[string]string) {
	storedTasks, err := a.Store.SchedulerTasks(ctx)
	if err != nil {
		a.Logger.Warn("refresh scheduler settings", "error", err)
		return
	}
	now := time.Now().In(location)
	for _, stored := range storedTasks {
		name := stored.Name
		if name == "" {
			name = strings.SplitN(stored.ID, "@", 2)[0]
		}
		if _, registered := tasks[name]; !registered {
			continue
		}
		if task := tasks[name]; task.typeID == "local" && !strings.HasSuffix(stored.ID, "@"+a.schedulerNodeID) {
			continue
		}
		if !stored.Enabled {
			delete(nextRuns, name)
			knownSchedules[name] = stored.Schedule
			continue
		}
		if _, scheduled := nextRuns[name]; scheduled && knownSchedules[name] == stored.Schedule {
			continue
		}
		parsed, parseErr := scheduler.ParseSchedule(stored.Schedule)
		if parseErr != nil {
			a.Logger.Warn("invalid scheduler task schedule", "task", name, "schedule", stored.Schedule, "error", parseErr)
			delete(nextRuns, name)
			continue
		}
		nextRuns[name] = parsed.Next(now)
		knownSchedules[name] = stored.Schedule
	}
}

func (a *App) RunScheduler(ctx context.Context) {
	updateCheck := scheduledUpdateCheck(ctx)
	if updateCheck == nil {
		updateCheck = func(context.Context) error { return errors.New("scheduled update service is unavailable") }
	}
	backupRun := scheduledBackup(ctx)
	if backupRun == nil {
		backupRun = func(context.Context, string) error { return errors.New("scheduled backup service is unavailable") }
	}
	peerFeedRun := scheduledPeerFeed(ctx)
	if peerFeedRun == nil {
		peerFeedRun = func(context.Context) error { return errors.New("scheduled peer feed service is unavailable") }
	}
	blocklistsRun := scheduledBlocklists(ctx)
	if blocklistsRun == nil {
		blocklistsRun = func(context.Context) error { return errors.New("scheduled blocklist service is unavailable") }
	}
	backupTaskRun := func(name string) func(context.Context) error {
		return func(ctx context.Context) error {
			return a.runBackupNotificationTask(ctx, name, backupRun)
		}
	}
	sslRenewalRun := func(ctx context.Context) error {
		err := a.renewServerCertificate(ctx)
		if err != nil {
			a.notifyServerCertificateRenewalFailure(ctx)
		}
		return err
	}
	taskCtx, cancelTasks := context.WithCancel(context.Background())
	defer cancelTasks()
	location, err := time.LoadLocation(a.configSnapshot().Scheduler.Timezone)
	if err != nil {
		location, err = time.LoadLocation("America/New_York")
		if err != nil {
			location = time.UTC
		}
		a.Logger.Warn("invalid scheduler.timezone; using default", "timezone", a.configSnapshot().Scheduler.Timezone, "default", location.String())
	}
	tasks := map[string]scheduledTask{
		"ssl_renewal":                {name: "ssl_renewal", typeID: "global", run: sslRenewalRun},
		"custom_domain_verification": {name: "custom_domain_verification", typeID: "global", run: a.retryCustomDomainVerification},
		"custom_domain_ssl_renewal": {name: "custom_domain_ssl_renewal", typeID: "global", run: func(ctx context.Context) error {
			monitorErr := a.monitorTLSCertificateExpiry(ctx)
			renewErr := a.renewCustomDomainCertificates(ctx)
			return errors.Join(monitorErr, renewErr)
		}},
		"custom_domain_cleanup": {name: "custom_domain_cleanup", typeID: "global", run: a.cleanupCustomDomains},
		"geoip_update":          {name: "geoip_update", typeID: "global", run: a.updateGeoIP},
		"public_ip_refresh":     {name: "public_ip_refresh", typeID: "local", run: a.refreshPublicIPs},
		"blocklist_update":      {name: "blocklist_update", typeID: "global", run: blocklistsRun},
		"ip_block_cleanup":      {name: "ip_block_cleanup", typeID: "local", run: a.checkExpiredIPBlocks},
		"database_check":        {name: "database_check", typeID: "local", run: a.checkDatabaseConnection},
		"disk_check":            {name: "disk_check", typeID: "local", run: a.checkDiskSpace},
		"update_check":          {name: "update_check", typeID: "global", run: updateCheck},
		"backup_daily":          {name: "backup_daily", typeID: "local", run: backupTaskRun("backup_daily")},
		"backup_hourly":         {name: "backup_hourly", typeID: "local", run: backupTaskRun("backup_hourly")},
		"peer_feed_retry":       {name: "peer_feed_retry", typeID: "local", run: peerFeedRun},
		"webhook_delivery": {name: "webhook_delivery", typeID: "global", run: func(ctx context.Context) error {
			monitorErr := a.monitorPeerConnectionStates(ctx)
			deliveryErr := a.deliverWebhookBatch(ctx)
			return errors.Join(monitorErr, deliveryErr)
		}},
		"digest_delivery": {name: "digest_delivery", typeID: "global", run: func(ctx context.Context) error {
			if !a.emailConfigured() {
				return nil
			}
			worker := service.OutboundDeliveryWorker{Store: a.Store, Sender: a.emailSenderSnapshot(), Logger: a.Logger, FQDN: a.configSnapshot().Server.FQDN, PublicOrigin: a.OutboundArchiveOrigin(), OneClickUnsubscribeURL: a.OneClickUnsubscribeURL}
			_, err := worker.DeliverDigestBatch(ctx, 25)
			return err
		}},
		"session_cleanup": {name: "session_cleanup", typeID: "local", run: a.cleanupSessions},
		"token_cleanup":   {name: "token_cleanup", typeID: "local", run: a.cleanupTokens},
		"article_expiry":  {name: "article_expiry", typeID: "global", run: a.expireArticles},
		"security_cleanup": {name: "security_cleanup", typeID: "local", run: func(ctx context.Context) error {
			return errors.Join(a.cleanupSecurityReports(ctx), a.cleanupNotifications(ctx), a.Store.RetireEncryptionKeyRotation(ctx, time.Now()))
		}},
		"privacy_request_worker":  {name: "privacy_request_worker", typeID: "global", run: a.processUserDataRequests},
		"privacy_request_cleanup": {name: "privacy_request_cleanup", typeID: "global", run: a.cleanupUserDataRequests},
		"user_activity_cleanup":   {name: "user_activity_cleanup", typeID: "global", run: a.cleanupUserModerationActivity},
		"healthcheck_self":        {name: "healthcheck_self", typeID: "local", run: a.checkSelfHealth},
	}
	nodeID, err := service.NewSecret(12)
	if err != nil {
		nodeID = fmt.Sprintf("node-%d", time.Now().UnixNano())
	}
	a.schedulerMu.Lock()
	a.schedulerTasks = tasks
	a.schedulerNodeID = nodeID
	a.schedulerCtx = taskCtx
	a.schedulerCancel = cancelTasks
	a.schedulerStopping = false
	if a.schedulerChanged == nil {
		a.schedulerChanged = make(chan struct{}, 1)
	}
	changed := a.schedulerChanged
	a.schedulerMu.Unlock()
	storedTasks, err := a.Store.SchedulerTasks(ctx)
	if err != nil {
		a.Logger.Error("load scheduler state", "error", err)
		a.stopSchedulerTasks()
		return
	}
	storedByID := make(map[string]store.SchedulerTask, len(storedTasks))
	for _, task := range storedTasks {
		storedByID[task.ID] = task
	}
	nextRuns := make(map[string]time.Time, len(tasks))
	knownSchedules := make(map[string]string, len(tasks))
	registered := make([]string, 0, len(tasks))
	catchUpWindow, err := time.ParseDuration(a.configSnapshot().Scheduler.CatchUpWindow)
	if err != nil || catchUpWindow <= 0 {
		catchUpWindow = time.Hour
	}
	startupNow := time.Now().In(location)
	type missedTask struct {
		name string
		at   int64
	}
	var catchUp []missedTask
	for name, task := range tasks {
		config, ok := a.schedulerTaskSettings(name)
		if !ok {
			continue
		}
		enabled := config.Enabled
		if name == "geoip_update" && !a.geoIPSettings().Enabled {
			enabled = false
		}
		parsed, parseErr := scheduler.ParseSchedule(config.Schedule)
		if parseErr != nil {
			a.Logger.Warn("invalid scheduler task schedule", "task", name, "schedule", config.Schedule, "error", parseErr)
			continue
		}
		nextRun := parsed.Next(startupNow)
		stateID := schedulerStateID(task, nodeID)
		stored, existed := storedByID[stateID]
		if name == "public_ip_refresh" && enabled {
			catchUp = append(catchUp, missedTask{name: name, at: startupNow.Unix()})
		}
		if name == "geoip_update" && enabled && (a.geoIPService == nil || !a.geoIPService.Available()) {
			catchUp = append(catchUp, missedTask{name: name, at: startupNow.Unix()})
		}
		if enabled && existed && stored.Enabled && stored.NextRun > 0 {
			missed := time.Unix(stored.NextRun, 0).In(location)
			if !missed.After(startupNow) && startupNow.Sub(missed) <= catchUpWindow {
				catchUp = append(catchUp, missedTask{name: name, at: stored.NextRun})
			}
		}
		if err := a.Store.SaveSchedulerTask(ctx, store.SchedulerTask{ID: stateID, Name: name, TaskType: task.typeID, Enabled: enabled, Schedule: config.Schedule, NextRun: nextRun.Unix()}); err != nil {
			a.Logger.Error("persist scheduler task", "task", name, "error", err)
			continue
		}
		if !enabled {
			continue
		}
		nextRuns[name] = nextRun
		knownSchedules[name] = config.Schedule
		registered = append(registered, name)
	}
	if len(registered) == 0 {
		a.stopSchedulerTasks()
		return
	}
	a.schedulerMu.Lock()
	a.schedulerStopping = false
	a.schedulerMu.Unlock()
	// Startup reports exactly which runnable tasks are registered.
	sort.Strings(registered)
	a.healthRegistry.set("scheduler", "ok")
	a.Logger.Info("scheduler started", "tasks", strings.Join(registered, ","))
	sort.Slice(catchUp, func(i, j int) bool { return catchUp[i].at < catchUp[j].at })
	for _, missed := range catchUp {
		task := tasks[missed.name]
		a.queueSchedulerTask(nodeID, task, a.schedulerTaskSettingsValue(missed.name))
	}
	healthTicker := time.NewTicker(time.Minute)
	defer healthTicker.Stop()
	for {
		now := time.Now().In(location)
		next := now.Add(time.Hour)
		for _, runAt := range nextRuns {
			if runAt.Before(next) {
				next = runAt
			}
		}
		delay := time.Until(next)
		if delay < 0 {
			delay = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			a.healthRegistry.set("scheduler", "error")
			a.stopSchedulerTasks()
			return
		case <-healthTicker.C:
			timer.Stop()
			a.healthRegistry.refresh(context.Background())
			a.refreshScheduledTasks(ctx, location, tasks, nextRuns, knownSchedules)
			continue
		case <-changed:
			updated, loadErr := time.LoadLocation(a.configSnapshot().Scheduler.Timezone)
			if loadErr == nil {
				location = updated
			}
			now := time.Now().In(location)
			for name, task := range tasks {
				settings, configured := a.schedulerTaskSettings(name)
				if !configured || !settings.Enabled || name == "geoip_update" && !a.geoIPSettings().Enabled {
					delete(nextRuns, name)
					delete(knownSchedules, name)
					continue
				}
				parsed, parseErr := scheduler.ParseSchedule(settings.Schedule)
				if parseErr != nil {
					delete(nextRuns, name)
					continue
				}
				nextRun := parsed.Next(now)
				nextRuns[name] = nextRun
				knownSchedules[name] = settings.Schedule
				if err := a.Store.SaveSchedulerTask(ctx, store.SchedulerTask{ID: schedulerStateID(task, nodeID), Name: name, TaskType: task.typeID, Enabled: true, Schedule: settings.Schedule, NextRun: nextRun.Unix()}); err != nil {
					a.Logger.Error("persist reloaded scheduler task", "task", name, "error", err)
				}
			}
			continue
		case <-timer.C:
		}
		now = time.Now().In(location)
		for name, runAt := range nextRuns {
			if runAt.After(now) {
				continue
			}
			settings := a.schedulerTaskSettingsValue(name)
			parsed, parseErr := scheduler.ParseSchedule(settings.Schedule)
			if parseErr != nil {
				delete(nextRuns, name)
				continue
			}
			nextRun := parsed.Next(now)
			nextRuns[name] = nextRun
			task := tasks[name]
			if err := a.Store.SaveSchedulerTask(ctx, store.SchedulerTask{ID: schedulerStateID(task, nodeID), Name: name, TaskType: task.typeID, Enabled: true, Schedule: settings.Schedule, NextRun: nextRun.Unix()}); err != nil {
				a.Logger.Error("persist next scheduler run", "task", name, "error", err)
			}
			a.queueSchedulerTask(nodeID, task, settings)
		}
	}
}

func (a *App) queueSchedulerTask(nodeID string, task scheduledTask, settings config.SchedulerTaskConfig) bool {
	a.schedulerMu.Lock()
	if a.schedulerStopping || a.schedulerCtx == nil || a.schedulerCtx.Err() != nil {
		a.schedulerMu.Unlock()
		return false
	}
	ctx := a.schedulerCtx
	a.schedulerWG.Add(1)
	a.schedulerMu.Unlock()
	go func() {
		defer a.schedulerWG.Done()
		a.runScheduledTask(ctx, nodeID, task, settings)
	}()
	return true
}

func (a *App) stopSchedulerTasks() {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if err := a.StopSchedulerTasks(ctx); err != nil {
		a.Logger.Error("scheduled tasks did not stop", "error", err)
	}
}

func (a *App) StopSchedulerTasks(ctx context.Context) error {
	a.schedulerMu.Lock()
	a.schedulerStopping = true
	cancel := a.schedulerCancel
	nodeID := a.schedulerNodeID
	a.schedulerMu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		a.schedulerWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		var interruptErr error
		if a.Store != nil && nodeID != "" {
			interruptCtx, interruptCancel := context.WithTimeout(context.Background(), 2*time.Second)
			interruptErr = a.Store.InterruptSchedulerRuns(interruptCtx, nodeID, time.Now().UTC().Unix(), "shutdown timeout exceeded")
			interruptCancel()
		}
		return errors.Join(fmt.Errorf("wait for scheduled tasks: %w", ctx.Err()), interruptErr)
	}
}

func (a *App) runScheduledTask(ctx context.Context, nodeID string, task scheduledTask, taskConfig config.SchedulerTaskConfig) {
	taskConfig = config.NormalizeSchedulerTaskConfig(taskConfig)
	maxAttempts := 1
	if taskConfig.RetryOnFail {
		maxAttempts = 4
	}
	baseDelay, err := time.ParseDuration(taskConfig.RetryDelay)
	if err != nil || baseDelay <= 0 {
		baseDelay = 5 * time.Minute
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := baseDelay * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		timeout, timeoutErr := time.ParseDuration(taskConfig.Timeout)
		if timeoutErr != nil || timeout <= 0 {
			timeout = time.Hour
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		err := a.runScheduledTaskAttempt(attemptCtx, nodeID, task, timeout)
		cancel()
		if err == nil {
			return
		}
		if attempt+1 == maxAttempts {
			if maxAttempts == 1 {
				a.Logger.Warn("scheduled task failed", "task", task.name, "error", err)
			} else {
				a.Logger.Error("scheduled task retries exhausted", "task", task.name, "attempts", maxAttempts, "error", err)
			}
		} else {
			a.Logger.Warn("scheduled task failed; retry scheduled", "task", task.name, "attempt", attempt+1, "error", err)
		}
	}
}

func (a *App) runScheduledTaskAttempt(ctx context.Context, nodeID string, task scheduledTask, timeouts ...time.Duration) (taskErr error) {
	startedAt := time.Now()
	now := startedAt.Unix()
	timeout := time.Hour
	if len(timeouts) > 0 && timeouts[0] > 0 {
		timeout = timeouts[0]
	}
	lease := 2 * timeout
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	taskID := schedulerStateID(task, nodeID)
	runID, acquired, err := a.Store.StartSchedulerRun(ctx, taskID, nodeID, now, startedAt.Add(-lease).Unix())
	if err != nil {
		return fmt.Errorf("start scheduler run: %w", err)
	}
	if !acquired {
		return nil
	}
	if a.metricsState != nil {
		a.metricsState.schedulerTaskStart(task.name)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			taskErr = fmt.Errorf("task panic: %v", recovered)
		}
		status, message := "success", ""
		if taskErr != nil {
			status, message = "failed", taskErr.Error()
		}
		finishCtx, cancelFinish := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFinish()
		if taskErr != nil {
			a.notifyScheduledTaskFailure(finishCtx, task.name)
		}
		if finishErr := a.Store.FinishSchedulerRun(finishCtx, runID, taskID, nodeID, status, message, now, time.Now().Unix()); finishErr != nil {
			a.Logger.Error("finish scheduled task", "task", task.name, "error", finishErr)
		}
		if a.metricsState != nil {
			a.metricsState.schedulerTaskEnd(task.name, startedAt, taskErr)
		}
		if taskErr == nil {
			a.Logger.Debug("scheduled task completed", "task", task.name, "duration", time.Since(startedAt))
		}
	}()
	if err := task.run(ctx); err != nil {
		return fmt.Errorf("task run: %w", err)
	}
	return nil
}

func (a *App) cleanupSessions(ctx context.Context) error {
	adminIdle := a.adminSessionIdleDuration()
	userIdle := a.userSessionIdleDuration()
	return a.Store.CleanupExpiredSessionsWithIdle(ctx, time.Now().UTC(), adminIdle, userIdle)
}

func (a *App) cleanupTokens(ctx context.Context) error {
	if err := a.Store.CleanupExpiredTokens(ctx, time.Now().UTC()); err != nil {
		return err
	}
	return a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE expires_at <= ?`, time.Now().UTC())
		return err
	})
}

func (a *App) cleanupSecurityReports(ctx context.Context) error {
	retentionDays := a.configSnapshot().Server.Security.Reports.RetentionDays
	if retentionDays < 1 || retentionDays > 3650 {
		retentionDays = 365
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	if err := a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at <= ?`, cutoff)
		return err
	}); err != nil {
		return err
	}
	blockRetentionDays := a.configSnapshot().Server.Security.IPBlocks.HistoryRetentionDays
	if blockRetentionDays < 1 || blockRetentionDays > 3650 {
		blockRetentionDays = 90
	}
	if err := a.Store.CleanupIPBlockHistory(ctx, time.Now().UTC(), time.Duration(blockRetentionDays)*24*time.Hour); err != nil {
		return err
	}
	oldKey := filepath.Join(filepath.Dir(a.ConfigPath), "security", "pgp.priv.old.asc.enc")
	info, err := os.Stat(oldKey)
	if err == nil && time.Since(info.ModTime()) >= 30*24*time.Hour {
		return os.Remove(oldKey)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (a *App) checkExpiredIPBlocks(ctx context.Context) error {
	blocks, err := a.Store.ListIPBlocks(ctx, true)
	if err != nil {
		return err
	}
	now, expired := time.Now().UTC(), 0
	for _, block := range blocks {
		if block.ReleasedAt == nil && block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			expired++
		}
	}
	if expired > 0 {
		a.Logger.Debug("expired IP blocks are excluded from enforcement", "count", expired)
	}
	return nil
}

func (a *App) checkSelfHealth(ctx context.Context) error {
	if err := a.Store.Ping(ctx, store.ServerOwner); err != nil {
		return fmt.Errorf("database health check: %w", err)
	}
	return nil
}

func (a *App) renewServerCertificate(ctx context.Context) (result error) {
	if !a.configSnapshot().Server.SSL.Enabled || !a.configSnapshot().Server.SSL.LetsEncrypt.Enabled {
		return nil
	}
	defer func() {
		code := ""
		if result != nil {
			code = classifyCertificateError(result)
		}
		a.recordServerCertificateAttempt(ctx, code)
	}()
	primaryHost := serverCertificatePrimaryDomain(a.configSnapshot().Server)
	if a.domainTLSConfig == nil || strings.TrimSpace(primaryHost) == "" {
		return errors.New("automatic TLS certificate renewal is not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.configSnapshot().Server.SSL.LetsEncrypt.Challenge == "dns-01" {
		if err := a.validateServerDNSProvider(); err != nil {
			return err
		}
		certPath := filepath.Join(filepath.Dir(a.ConfigPath), "ssl", "letsencrypt", a.configSnapshot().Server.FQDN, "fullchain.pem")
		if certificate, err := tls.LoadX509KeyPair(certPath, filepath.Join(filepath.Dir(certPath), "privkey.pem")); err == nil && len(certificate.Certificate) > 0 {
			if leaf, parseErr := x509.ParseCertificate(certificate.Certificate[0]); parseErr == nil && time.Until(leaf.NotAfter) > time.Duration(a.configSnapshot().Server.Features.CustomDomains.SSLRenewalDays)*24*time.Hour {
				return nil
			}
		}
		if err := a.renewServerDNSCertificate(ctx); err != nil {
			return err
		}
		a.notifyAdmins(ctx, "ssl_renewed", "success", "SSL certificate renewed", "The server certificate was renewed successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", true)
		return nil
	}
	certificate, err := a.domainTLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: primaryHost})
	if err != nil {
		return fmt.Errorf("renew server TLS certificate: %w", err)
	}
	if certificate == nil || len(certificate.Certificate) == 0 {
		return errors.New("automatic TLS certificate renewal returned an empty certificate")
	}
	a.notifyAdmins(ctx, "ssl_renewed", "success", "SSL certificate renewed", "The server certificate was renewed successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", true)
	return nil
}

func (a *App) updateGeoIP(ctx context.Context) error {
	if !a.geoIPSettings().Enabled {
		return nil
	}
	if a.geoIPService == nil {
		return errors.New("GeoIP service is unavailable")
	}
	err := a.geoIPService.Update(ctx)
	a.healthRegistry.refresh(context.Background())
	return err
}

func (a *App) retryCustomDomainVerification(ctx context.Context) error {
	domains, err := a.Store.PendingCustomDomains(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, domain := range domains {
		if err := a.verifyCustomDomain(ctx, domain); err != nil && err.Error() != "TXT_RECORD_MISSING" && !strings.HasPrefix(err.Error(), "DNS_LOOKUP_FAILED") {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (a *App) renewCustomDomainCertificates(ctx context.Context) error {
	window := time.Duration(a.configSnapshot().Server.Features.CustomDomains.SSLRenewalDays) * 24 * time.Hour
	domains, err := a.Store.CustomDomainsNeedingSSLRenewal(ctx, time.Now().Add(window))
	if err != nil {
		return err
	}
	var failures []error
	for _, domain := range domains {
		challenge := domain.SSLChallenge
		if challenge == "" {
			challenge = "auto"
		}
		if err := a.enableCustomDomainSSL(ctx, domain, challenge); err != nil {
			failures = append(failures, fmt.Errorf("renew %s: %w", domain.Domain, err))
		}
	}
	return errors.Join(failures...)
}

type peerWebhookState map[string]bool

type certificateWebhookState struct {
	Fingerprint  string `json:"fingerprint"`
	LastNoticeAt int    `json:"last_notice_at"`
}

func (a *App) monitorPeerConnectionStates(ctx context.Context) error {
	peers, err := a.Store.ListPeers(ctx)
	if err != nil {
		return fmt.Errorf("list peers for webhook monitoring: %w", err)
	}
	previous := make(peerWebhookState)
	if raw, err := a.Store.WebhookEventState(ctx, "peer_connection_states"); err == nil {
		if err := json.Unmarshal([]byte(raw), &previous); err != nil {
			return fmt.Errorf("decode peer webhook state: %w", err)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read peer webhook state: %w", err)
	}

	next := make(peerWebhookState)
	for _, peer := range peers {
		if !peer.Enabled {
			continue
		}
		online := a.testPeerConnection(ctx, peer) == nil
		next[peer.ID] = online
		old, observed := previous[peer.ID]
		if !observed || old == online {
			continue
		}
		state := "offline"
		if online {
			state = "online"
		}
		severity := "warning"
		if online {
			severity = "info"
		}
		subject := fmt.Sprintf("Peer %s connection changed", peer.Hostname)
		body := fmt.Sprintf("Peer %s:%d is now %s.", peer.Hostname, peer.Port, state)
		if err := a.enqueueOperationalWebhook(ctx, "peer.state_changed", subject, body, severity); err != nil {
			return err
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("encode peer webhook state: %w", err)
		}
		if err := a.Store.SetWebhookEventState(ctx, "peer_connection_states", string(encoded)); err != nil {
			return fmt.Errorf("save peer webhook state: %w", err)
		}
		previous[peer.ID] = online
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode peer webhook state: %w", err)
	}
	if err := a.Store.SetWebhookEventState(ctx, "peer_connection_states", string(encoded)); err != nil {
		return fmt.Errorf("save peer webhook state: %w", err)
	}
	return nil
}

func (a *App) monitorTLSCertificateExpiry(ctx context.Context) error {
	state := make(map[string]certificateWebhookState)
	if raw, err := a.Store.WebhookEventState(ctx, "tls_certificate_expiry"); err == nil {
		if err := json.Unmarshal([]byte(raw), &state); err != nil {
			return fmt.Errorf("decode TLS webhook state: %w", err)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read TLS webhook state: %w", err)
	}

	var failures []error
	if a.configSnapshot().Server.SSL.Enabled {
		configDir := filepath.Dir(a.ConfigPath)
		certPath, keyPath, err := nntp.ResolveCertificate(configDir, a.configSnapshot().Server.SSL.Cert, a.configSnapshot().Server.SSL.Key, a.configSnapshot().Server.FQDN)
		if err != nil {
			failures = append(failures, fmt.Errorf("resolve server TLS certificate for webhook monitoring: %w", err))
		} else if certificate, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			failures = append(failures, fmt.Errorf("load server TLS certificate for webhook monitoring: %w", err))
		} else if len(certificate.Certificate) == 0 {
			failures = append(failures, errors.New("server TLS certificate chain is empty"))
		} else if leaf, err := x509.ParseCertificate(certificate.Certificate[0]); err != nil {
			failures = append(failures, fmt.Errorf("parse server TLS certificate for webhook monitoring: %w", err))
		} else if err := a.recordCertificateExpiry(ctx, state, "global:"+a.configSnapshot().Server.FQDN, a.configSnapshot().Server.FQDN, leaf); err != nil {
			failures = append(failures, err)
		}
	}

	for offset := 0; ; offset += 200 {
		domains, err := a.Store.ListAllCustomDomains(ctx, 200, offset)
		if err != nil {
			failures = append(failures, fmt.Errorf("list custom domains for TLS webhook monitoring: %w", err))
			break
		}
		for _, domain := range domains {
			if !domain.SSLEnabled || domain.Status != "active" || domain.VerificationStatus != "verified" || domain.SSLExpiresAt == nil || domain.SSLCertPEM == "" {
				continue
			}
			ciphertext, err := decodeCredentialCiphertext(domain.SSLCertPEM)
			if err != nil {
				failures = append(failures, fmt.Errorf("decode TLS certificate for %s: %w", domain.Domain, err))
				continue
			}
			certificatePEM, _, err := a.decryptInstallationSecret(ctx, ciphertext)
			clear(ciphertext)
			if err != nil {
				failures = append(failures, fmt.Errorf("decrypt TLS certificate for %s: %w", domain.Domain, err))
				continue
			}
			keyCiphertext, err := decodeCredentialCiphertext(domain.SSLKeyPEM)
			if err != nil {
				clear(certificatePEM)
				failures = append(failures, fmt.Errorf("decode TLS private key for %s: %w", domain.Domain, err))
				continue
			}
			privateKeyPEM, _, err := a.decryptInstallationSecret(ctx, keyCiphertext)
			clear(keyCiphertext)
			if err != nil {
				clear(certificatePEM)
				failures = append(failures, fmt.Errorf("decrypt TLS private key for %s: %w", domain.Domain, err))
				continue
			}
			certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
			clear(certificatePEM)
			clear(privateKeyPEM)
			if err != nil {
				failures = append(failures, fmt.Errorf("parse TLS certificate for %s: %w", domain.Domain, err))
				continue
			}
			if len(certificate.Certificate) == 0 {
				failures = append(failures, fmt.Errorf("TLS certificate chain for %s is empty", domain.Domain))
				continue
			}
			leaf, err := x509.ParseCertificate(certificate.Certificate[0])
			if err != nil {
				failures = append(failures, fmt.Errorf("parse TLS leaf certificate for %s: %w", domain.Domain, err))
				continue
			}
			if err := a.recordCertificateExpiry(ctx, state, "custom:"+domain.ID, domain.Domain, leaf); err != nil {
				failures = append(failures, err)
			}
		}
		if len(domains) < 200 {
			break
		}
	}

	encoded, err := json.Marshal(state)
	if err != nil {
		failures = append(failures, fmt.Errorf("encode TLS webhook state: %w", err))
	} else if err := a.Store.SetWebhookEventState(ctx, "tls_certificate_expiry", string(encoded)); err != nil {
		failures = append(failures, fmt.Errorf("save TLS webhook state: %w", err))
	}
	return errors.Join(failures...)
}

func (a *App) recordCertificateExpiry(ctx context.Context, states map[string]certificateWebhookState, id, label string, certificate *x509.Certificate) error {
	if certificate == nil {
		return nil
	}
	digest := sha256.Sum256(certificate.Raw)
	fingerprint := hex.EncodeToString(digest[:])
	remainingDays := int(math.Ceil(time.Until(certificate.NotAfter).Hours() / 24))
	threshold := 0
	for _, candidate := range []int{30, 14, 7, 3, 1} {
		if remainingDays > 0 && remainingDays <= candidate {
			threshold = candidate
		}
	}
	previous := states[id]
	if previous.Fingerprint != fingerprint {
		previous = certificateWebhookState{Fingerprint: fingerprint}
	}
	if threshold != 0 && threshold != previous.LastNoticeAt && (previous.LastNoticeAt == 0 || threshold < previous.LastNoticeAt) {
		body := fmt.Sprintf("TLS certificate for %s expires in %d days on %s.", label, remainingDays, certificate.NotAfter.UTC().Format("2006-01-02"))
		if err := a.enqueueOperationalWebhook(ctx, "tls.expiring", "TLS certificate expiring", body, "warning"); err != nil {
			return err
		}
		kind := "warning"
		if remainingDays < 3 {
			kind = "error"
		}
		a.notifyAdmins(ctx, "ssl_expiring", kind, "TLS certificate expiring", body, "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", remainingDays < 3)
		previous.LastNoticeAt = threshold
	}
	states[id] = previous
	return nil
}

func (a *App) enqueueOperationalWebhook(ctx context.Context, event, subject, body, severity string) error {
	payload := map[string]any{
		"role": "server", "event": event, "subject": subject, "body": body,
		"severity": severity, "timestamp": time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		"project_name": "usenexus", "project_version": a.version,
		"app_url": a.BuildURL(nil, "/"),
	}
	if err := a.Store.EnqueueWebhookEvent(ctx, event, payload); err != nil {
		return fmt.Errorf("queue %s webhook event: %w", event, err)
	}
	return nil
}

func (a *App) cleanupCustomDomains(ctx context.Context) error {
	ttl, err := time.ParseDuration(a.configSnapshot().Server.Features.CustomDomains.VerificationTTL)
	if err != nil {
		return err
	}
	deleted, err := a.Store.ExpireUnverifiedCustomDomains(ctx, time.Now().Add(-ttl))
	if err != nil {
		return err
	}
	if deleted > 0 {
		a.invalidateCustomDomainCache()
	}
	return nil
}
