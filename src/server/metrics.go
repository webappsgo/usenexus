package server

import (
	"bufio"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/webappsgo/usenexus/src/server/store"
)

type metricsState struct {
	registry                 *prometheus.Registry
	lokiStatusProvider       func() map[string]any
	remoteLogDroppedProvider func() uint64
	requests                 *prometheus.CounterVec
	requestTotal             atomic.Int64
	activeCount              atomic.Int64
	activeConnections        atomic.Int64
	requestBucketsMu         sync.Mutex
	requestBuckets           map[int64]int64
	errorBuckets             map[int64]int64
	duration                 *prometheus.HistogramVec
	requestSize              *prometheus.HistogramVec
	responseSize             *prometheus.HistogramVec
	activeRequests           prometheus.Gauge
	authAttempts             *prometheus.CounterVec
	dbQueries                *prometheus.CounterVec
	dbDuration               *prometheus.HistogramVec
	dbErrors                 *prometheus.CounterVec
	dbBusy                   prometheus.Counter
	sqlite                   bool
	schedulerTotal           *prometheus.CounterVec
	schedulerTime            *prometheus.HistogramVec
	schedulerRun             *prometheus.GaugeVec
	schedulerLast            *prometheus.GaugeVec
	cacheHits                *prometheus.CounterVec
	cacheMisses              *prometheus.CounterVec
	cacheEvictions           *prometheus.CounterVec
	cacheSize                *prometheus.GaugeVec
	cacheBytes               *prometheus.GaugeVec
	peerConnections          prometheus.Gauge
	peerArticles             *prometheus.CounterVec
}

func (m *metricsState) requestStats(now time.Time) (int64, int64, int64) {
	if m == nil {
		return 0, 0, 0
	}
	cutoff := now.UTC().Add(-24 * time.Hour).Truncate(time.Minute).Unix()
	m.requestBucketsMu.Lock()
	var lastDay int64
	for minute, count := range m.requestBuckets {
		if minute >= cutoff {
			lastDay += count
		}
	}
	m.requestBucketsMu.Unlock()
	return m.requestTotal.Load(), lastDay, m.activeConnections.Load()
}

func (m *metricsState) requestErrorStats(now time.Time) int64 {
	if m == nil {
		return 0
	}
	cutoff := now.UTC().Add(-24 * time.Hour).Truncate(time.Minute).Unix()
	m.requestBucketsMu.Lock()
	defer m.requestBucketsMu.Unlock()
	var lastDay int64
	for minute, count := range m.errorBuckets {
		if minute >= cutoff {
			lastDay += count
		}
	}
	return lastDay
}

func newMetricsState(app *App) *metricsState {
	metricsConfig := app.Config.Server.Metrics
	state := &metricsState{
		registry:        prometheus.NewRegistry(),
		requestBuckets:  make(map[int64]int64),
		requests:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_http_requests_total", Help: "Total HTTP requests served."}, []string{"method", "path", "status"}),
		duration:        prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "usenexus_http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: validMetricBuckets(metricsConfig.DurationBuckets, []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10})}, []string{"method", "path"}),
		requestSize:     prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "usenexus_http_request_size_bytes", Help: "HTTP request body size in bytes.", Buckets: validMetricBuckets(metricsConfig.SizeBuckets, []float64{100, 1000, 10000, 100000, 1000000, 10000000})}, []string{"method", "path"}),
		responseSize:    prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "usenexus_http_response_size_bytes", Help: "HTTP response body size in bytes.", Buckets: validMetricBuckets(metricsConfig.SizeBuckets, []float64{100, 1000, 10000, 100000, 1000000, 10000000})}, []string{"method", "path"}),
		activeRequests:  prometheus.NewGauge(prometheus.GaugeOpts{Name: "usenexus_http_active_requests", Help: "HTTP requests currently being served."}),
		authAttempts:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_auth_attempts_total", Help: "Total authentication attempts."}, []string{"method", "status"}),
		dbQueries:       prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_db_queries_total", Help: "Total database queries."}, []string{"operation", "table"}),
		dbDuration:      prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "usenexus_db_query_duration_seconds", Help: "Database query duration in seconds.", Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}}, []string{"operation", "table"}),
		dbErrors:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_db_errors_total", Help: "Total database errors by safe error class."}, []string{"operation", "error_type"}),
		dbBusy:          prometheus.NewCounter(prometheus.CounterOpts{Name: "usenexus_db_busy_total", Help: "SQLite writes that encountered a busy or locked error."}),
		sqlite:          strings.EqualFold(app.Config.Database.Driver, "sqlite") || strings.EqualFold(app.Config.Database.Driver, "sqlite3"),
		schedulerTotal:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_scheduler_tasks_total", Help: "Total scheduled task executions."}, []string{"task", "status"}),
		schedulerTime:   prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "usenexus_scheduler_task_duration_seconds", Help: "Scheduled task duration in seconds.", Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}}, []string{"task"}),
		schedulerRun:    prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "usenexus_scheduler_tasks_running", Help: "Currently running scheduled task instances."}, []string{"task"}),
		schedulerLast:   prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "usenexus_scheduler_last_run_timestamp", Help: "Unix timestamp of last scheduled task execution."}, []string{"task"}),
		peerConnections: prometheus.NewGauge(prometheus.GaugeOpts{Name: "usenexus_peer_connections", Help: "Currently authenticated inbound NNTP peer connections."}),
		peerArticles:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_peer_articles_total", Help: "Articles accepted from or delivered to configured NNTP peers."}, []string{"direction"}),
	}
	state.registry.MustRegister(state.requests, state.duration, state.requestSize, state.responseSize, state.activeRequests, state.authAttempts, state.dbQueries, state.dbDuration, state.dbErrors, state.dbBusy, state.schedulerTotal, state.schedulerTime, state.schedulerRun, state.schedulerLast, state.peerConnections, state.peerArticles)
	systemRegisterer := prometheus.WrapRegistererWithPrefix("usenexus_", state.registry)
	if metricsConfig.IncludeRuntime {
		systemRegisterer.MustRegister(collectors.NewGoCollector())
		state.registerRuntimeMetrics(systemRegisterer)
	}
	if metricsConfig.IncludeSystem {
		systemRegisterer.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
		state.registerSystemMetrics(app)
	}
	state.registerApplicationMetrics(app)
	return state
}

func (m *metricsState) registerRuntimeMetrics(registerer prometheus.Registerer) {
	registerer.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_go_goroutines", Help: "Number of goroutines."}, func() float64 { return float64(runtime.NumGoroutine()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_go_mem_alloc_bytes", Help: "Go heap bytes allocated and in use."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.Alloc)
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_go_mem_sys_bytes", Help: "Go runtime bytes obtained from the system."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.Sys)
		}),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "usenexus_go_gc_runs_total", Help: "Total Go garbage collection runs."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.NumGC)
		}),
		prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "usenexus_go_gc_pause_total_seconds", Help: "Total time spent in Go garbage collection pauses."}, func() float64 {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			return float64(stats.PauseTotalNs) / float64(time.Second)
		}),
	)
}

func (m *metricsState) registerSystemMetrics(app *App) {
	diskPath := app.Store.DataDirectory()
	if diskPath == "" {
		var err error
		diskPath, err = os.Getwd()
		if err != nil {
			diskPath = "."
		}
	}
	m.registry.MustRegister(newSystemMetricsCollector(diskPath))
}

type systemMetricsCollector struct {
	diskPath    string
	cpuUsage    *prometheus.Desc
	memoryUsage *prometheus.Desc
	memoryUsed  *prometheus.Desc
	memoryTotal *prometheus.Desc
	diskUsage   *prometheus.Desc
	diskUsed    *prometheus.Desc
	diskTotal   *prometheus.Desc
}

func newSystemMetricsCollector(diskPath string) *systemMetricsCollector {
	return &systemMetricsCollector{
		diskPath:    diskPath,
		cpuUsage:    prometheus.NewDesc("usenexus_system_cpu_usage_percent", "Host CPU usage percentage.", nil, nil),
		memoryUsage: prometheus.NewDesc("usenexus_system_memory_usage_percent", "Host memory usage percentage.", nil, nil),
		memoryUsed:  prometheus.NewDesc("usenexus_system_memory_used_bytes", "Host memory currently in use.", nil, nil),
		memoryTotal: prometheus.NewDesc("usenexus_system_memory_total_bytes", "Total host memory.", nil, nil),
		diskUsage:   prometheus.NewDesc("usenexus_system_disk_usage_percent", "Disk usage percentage for the data directory.", []string{"path"}, nil),
		diskUsed:    prometheus.NewDesc("usenexus_system_disk_used_bytes", "Disk space used by the data directory filesystem.", []string{"path"}, nil),
		diskTotal:   prometheus.NewDesc("usenexus_system_disk_total_bytes", "Total space on the data directory filesystem.", []string{"path"}, nil),
	}
}

func (c *systemMetricsCollector) Describe(metrics chan<- *prometheus.Desc) {
	metrics <- c.cpuUsage
	metrics <- c.memoryUsage
	metrics <- c.memoryUsed
	metrics <- c.memoryTotal
	metrics <- c.diskUsage
	metrics <- c.diskUsed
	metrics <- c.diskTotal
}

func (c *systemMetricsCollector) Collect(metrics chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if cpuPercent, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(cpuPercent) > 0 {
		metrics <- prometheus.MustNewConstMetric(c.cpuUsage, prometheus.GaugeValue, cpuPercent[0])
	}
	if memory, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		metrics <- prometheus.MustNewConstMetric(c.memoryUsage, prometheus.GaugeValue, memory.UsedPercent)
		metrics <- prometheus.MustNewConstMetric(c.memoryUsed, prometheus.GaugeValue, float64(memory.Used))
		metrics <- prometheus.MustNewConstMetric(c.memoryTotal, prometheus.GaugeValue, float64(memory.Total))
	}
	if usage, err := disk.UsageWithContext(ctx, c.diskPath); err == nil {
		metrics <- prometheus.MustNewConstMetric(c.diskUsage, prometheus.GaugeValue, usage.UsedPercent, c.diskPath)
		metrics <- prometheus.MustNewConstMetric(c.diskUsed, prometheus.GaugeValue, float64(usage.Used), c.diskPath)
		metrics <- prometheus.MustNewConstMetric(c.diskTotal, prometheus.GaugeValue, float64(usage.Total), c.diskPath)
	}
}

func validMetricBuckets(configured, fallback []float64) []float64 {
	if len(configured) == 0 {
		return fallback
	}
	previous := 0.0
	for _, bucket := range configured {
		if math.IsNaN(bucket) || math.IsInf(bucket, 0) || bucket <= previous || bucket > 1e12 {
			return fallback
		}
		previous = bucket
	}
	return configured
}

func (m *metricsState) observeDatabase(query string, duration time.Duration, err error) {
	operation, table := databaseMetricLabels(query)
	m.dbQueries.WithLabelValues(operation, table).Inc()
	m.dbDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
	if err == nil {
		return
	}
	m.dbErrors.WithLabelValues(operation, databaseErrorType(err)).Inc()
	message := strings.ToLower(err.Error())
	if m.sqlite && operation != "select" && (strings.Contains(message, "busy") || strings.Contains(message, "locked")) {
		m.dbBusy.Inc()
	}
}

func databaseMetricLabels(query string) (string, string) {
	fields := strings.Fields(strings.ToLower(query))
	if len(fields) == 0 {
		return "other", "other"
	}
	operation, tableIndex := "other", -1
	switch fields[0] {
	case "select":
		operation, tableIndex = "select", afterKeyword(fields, "from")
	case "insert", "replace":
		operation, tableIndex = "insert", afterKeyword(fields, "into")
	case "update":
		operation, tableIndex = "update", 1
	case "delete":
		operation, tableIndex = "delete", afterKeyword(fields, "from")
	}
	if tableIndex < 0 || tableIndex >= len(fields) {
		return operation, "other"
	}
	for tableIndex < len(fields) && (fields[tableIndex] == "from" || fields[tableIndex] == "into") {
		tableIndex++
	}
	if tableIndex >= len(fields) {
		return operation, "other"
	}
	table := strings.Trim(fields[tableIndex], "`\"'[(")
	table = strings.TrimRight(table, ",);`\"'")
	for _, char := range table {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return operation, "other"
		}
	}
	if table == "" || len(table) > 63 {
		return operation, "other"
	}
	return operation, table
}

func afterKeyword(fields []string, keyword string) int {
	for index, field := range fields {
		if field == keyword {
			return index + 1
		}
	}
	return -1
}

func databaseErrorType(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "timeout"
	}
	if errors.Is(err, driver.ErrBadConn) {
		return "connection"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "unique") || strings.Contains(message, "duplicate"):
		return "duplicate"
	case strings.Contains(message, "constraint"):
		return "constraint"
	case strings.Contains(message, "connection") || strings.Contains(message, "closed"):
		return "connection"
	default:
		return "other"
	}
}

func (m *metricsState) registerApplicationMetrics(app *App) {
	version, commit, buildDate := applicationBuildInfo()
	appInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "usenexus_app_info", Help: "Build and runtime information for usenexus."}, []string{"version", "commit", "build_date", "go_version"})
	appInfo.WithLabelValues(version, commit, buildDate, runtime.Version()).Set(1)
	started := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_app_start_timestamp", Help: "Unix timestamp when the application started."}, func() float64 { return float64(app.started.Unix()) })
	uptime := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_app_uptime_seconds", Help: "Seconds since the application started."}, func() float64 { return time.Since(app.started).Seconds() })
	groups := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_groups_total", Help: "Public newsgroups stored by usenexus."}, func() float64 { return app.countMetricRows(`SELECT COUNT(*) FROM groups WHERE visibility = 'public'`) })
	articles := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_articles_total", Help: "Active articles in public newsgroups."}, func() float64 {
		return app.countMetricRows(`SELECT COUNT(DISTINCT a.message_id) FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE a.state = 'active' AND g.visibility = 'public'`)
	})
	subscriptions := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_subscriptions_total", Help: "Confirmed user subscriptions."}, func() float64 { return app.countMetricRows(`SELECT COUNT(*) FROM subscriptions WHERE confirmed = 1`) })
	deliveries := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_delivery_queue_depth", Help: "Pending subscriber email deliveries."}, func() float64 { return app.countMetricRows(`SELECT COUNT(*) FROM outbound_deliveries`) })
	connectionsOpen := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_db_connections_open", Help: "Open database connections."}, func() float64 { return float64(app.Store.Stats(store.ServerOwner).OpenConnections) })
	connectionsInUse := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_db_connections_in_use", Help: "Database connections currently in use."}, func() float64 { return float64(app.Store.Stats(store.ServerOwner).InUse) })
	m.cacheHits = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_cache_hits_total", Help: "Custom domain cache hits."}, []string{"cache"})
	m.cacheMisses = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_cache_misses_total", Help: "Custom domain cache misses."}, []string{"cache"})
	m.cacheEvictions = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "usenexus_cache_evictions_total", Help: "Custom domain cache evictions."}, []string{"cache"})
	m.cacheSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "usenexus_cache_size", Help: "Number of current items in the cache."}, []string{"cache"})
	m.cacheBytes = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "usenexus_cache_bytes", Help: "Cached key and string payload bytes, excluding Go map overhead."}, []string{"cache"})
	m.cacheSize.WithLabelValues("custom_domains").Set(0)
	m.cacheBytes.WithLabelValues("custom_domains").Set(0)
	activeSessions := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_auth_sessions_active", Help: "Administrator and user sessions that have not expired."}, func() float64 {
		return app.countMetricRows(`SELECT (SELECT COUNT(*) FROM admin_sessions WHERE expires_at > CURRENT_TIMESTAMP) + (SELECT COUNT(*) FROM user_sessions WHERE expires_at > CURRENT_TIMESTAMP)`)
	})
	users := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_users_total", Help: "Registered non-suspended users."}, func() float64 { return app.countMetricRows(`SELECT COUNT(*) FROM users WHERE suspended = 0`) })
	activeUsers := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_users_active", Help: "Users active within the last 24 hours."}, func() float64 {
		return app.countMetricRowsSince(`SELECT COUNT(*) FROM users WHERE suspended = 0 AND last_active_at > ?`, time.Now().Add(-24*time.Hour))
	})
	activeTokens := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_api_tokens_active", Help: "Non-expired API tokens."}, func() float64 {
		return app.countMetricRows(`SELECT COUNT(*) FROM tokens WHERE expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP`)
	})
	peerDeliveries := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_peer_delivery_queue_depth", Help: "Queued outbound peer article deliveries."}, func() float64 { return app.countMetricRows(`SELECT COUNT(*) FROM peer_outbound_deliveries`) })
	remoteLogDropped := prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "usenexus_remote_log_dropped_events_total", Help: "Remote log events dropped because a bounded sink queue was full."}, func() float64 {
		if m.remoteLogDroppedProvider == nil {
			return 0
		}
		return float64(m.remoteLogDroppedProvider())
	})
	state := []prometheus.Collector{appInfo, started, uptime, groups, articles, subscriptions, deliveries, connectionsOpen, connectionsInUse, m.cacheHits, m.cacheMisses, m.cacheEvictions, m.cacheSize, m.cacheBytes, activeSessions, users, activeUsers, activeTokens, peerDeliveries, remoteLogDropped}
	state = append(state, prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "usenexus_scheduler_tasks_configured", Help: "Configured scheduler tasks."}, func() float64 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		tasks, err := app.Store.SchedulerTasks(ctx)
		if err != nil {
			return 0
		}
		return float64(len(tasks))
	}))
	m.registry.MustRegister(state...)
}

func (a *App) RecordPeerConnection(delta int) {
	if a.metricsState != nil {
		a.metricsState.peerConnections.Add(float64(delta))
	}
}

func (a *App) RecordPeerArticle(direction string) {
	if a.metricsState == nil || direction != "in" && direction != "out" {
		return
	}
	a.metricsState.peerArticles.WithLabelValues(direction).Inc()
}

func (a *App) recordAuthentication(method, status string) {
	if a.metricsState != nil {
		a.metricsState.authAttempts.WithLabelValues(method, status).Inc()
	}
}

func (m *metricsState) recordDomainCache(hit bool) {
	if hit {
		m.cacheHits.WithLabelValues("custom_domains").Inc()
	} else {
		m.cacheMisses.WithLabelValues("custom_domains").Inc()
	}
}

func (a *App) updateDomainCacheMetrics() {
	if a.metricsState == nil {
		return
	}
	now := time.Now()
	items, bytes := 0, 0
	a.domainCacheMu.RLock()
	for key, entry := range a.domainCache {
		if now.After(entry.expiresAt) {
			continue
		}
		items++
		bytes += len(key) + len(entry.domain.ID) + len(entry.domain.Domain) + len(entry.domain.VerificationToken) + len(entry.domain.SSLKeyPEM) + len(entry.domain.SSLCertPEM)
	}
	a.domainCacheMu.RUnlock()
	a.metricsState.cacheSize.WithLabelValues("custom_domains").Set(float64(items))
	a.metricsState.cacheBytes.WithLabelValues("custom_domains").Set(float64(bytes))
}

func (m *metricsState) schedulerTaskStart(task string) {
	m.schedulerRun.WithLabelValues(task).Inc()
}

func (m *metricsState) schedulerTaskEnd(task string, started time.Time, err error) {
	m.schedulerRun.WithLabelValues(task).Dec()
	m.schedulerTime.WithLabelValues(task).Observe(time.Since(started).Seconds())
	status := "success"
	if err != nil {
		status = "error"
	}
	m.schedulerTotal.WithLabelValues(task, status).Inc()
	m.schedulerLast.WithLabelValues(task).SetToCurrentTime()
}

func applicationBuildInfo() (version, commit, buildDate string) {
	version, commit, buildDate = os.Getenv("VERSION"), os.Getenv("COMMIT_ID"), os.Getenv("BUILD_DATE")
	if info, ok := debug.ReadBuildInfo(); ok {
		if version == "" {
			version = info.Main.Version
			if version == "(devel)" {
				version = "devel"
			}
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				if commit == "" && len(setting.Value) >= 7 {
					commit = setting.Value[:7]
				}
			case "vcs.time":
				if buildDate == "" {
					buildDate = setting.Value
				}
			}
		}
	}
	if version == "" {
		version = "devel"
	}
	if commit == "" {
		commit = "N/A"
	}
	return version, commit, buildDate
}

func (a *App) countMetricRows(query string) float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var count int64
	var err error
	if a.Store.HasCombinedRead() {
		err = a.Store.ReadCombined(ctx, func(ctx context.Context, conn store.ReadOnlyDatabase) error {
			return conn.QueryRowContext(ctx, a.Store.BindCombined(query)).Scan(&count)
		})
	} else {
		err = a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, a.Store.BindCombined(query)).Scan(&count)
		})
	}
	if err != nil {
		return 0
	}
	return float64(count)
}

func (a *App) countMetricRowsSince(query string, since time.Time) float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var count int64
	if err := a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, a.Store.BindCombined(query), since).Scan(&count)
	}); err != nil {
		return 0
	}
	return float64(count)
}

func (m *metricsState) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := strings.ToUpper(r.Method)
		if method != http.MethodGet && method != http.MethodPost && method != http.MethodPut && method != http.MethodDelete && method != http.MethodPatch && method != http.MethodOptions && method != http.MethodHead {
			method = "OTHER"
		}
		started := time.Now()
		var requestBytes atomic.Int64
		if r.Body != nil {
			r.Body = &metricsCountingBody{ReadCloser: r.Body, count: &requestBytes}
		}
		m.activeRequests.Inc()
		m.activeCount.Add(1)
		response := &metricsResponseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			m.activeRequests.Dec()
			m.activeCount.Add(-1)
			path := ""
			if route := chi.RouteContext(r.Context()); route != nil {
				path = route.RoutePattern()
			}
			if path == "" {
				path = normalizeMetricsPath(r.URL.Path)
			}
			labels := []string{method, path}
			m.requests.WithLabelValues(method, path, fmt.Sprint(response.status)).Inc()
			m.requestTotal.Add(1)
			m.requestBucketsMu.Lock()
			bucket := time.Now().UTC().Truncate(time.Minute).Unix()
			m.requestBuckets[bucket]++
			if response.status >= http.StatusInternalServerError {
				if m.errorBuckets == nil {
					m.errorBuckets = make(map[int64]int64)
				}
				m.errorBuckets[bucket]++
			}
			for hour := range m.requestBuckets {
				if hour < bucket-24*60*int64(time.Minute/time.Second) {
					delete(m.requestBuckets, hour)
					delete(m.errorBuckets, hour)
				}
			}
			m.requestBucketsMu.Unlock()
			m.duration.WithLabelValues(labels...).Observe(time.Since(started).Seconds())
			requestBytesValue := requestBytes.Load()
			if requestBytesValue == 0 && r.ContentLength > 0 {
				requestBytesValue = r.ContentLength
			}
			m.requestSize.WithLabelValues(labels...).Observe(float64(requestBytesValue))
			m.responseSize.WithLabelValues(labels...).Observe(float64(response.bytes))
		}()
		next.ServeHTTP(response, r)
	})
}

func normalizeMetricsPath(path string) string {
	if path == "" {
		return "/"
	}
	parts := strings.Split(path, "/")
	for index, part := range parts {
		if len(part) >= 16 {
			isHex := true
			for _, char := range part {
				if (char < '0' || char > '9') && (char < 'a' || char > 'f') && (char < 'A' || char > 'F') && char != '-' {
					isHex = false
					break
				}
			}
			if isHex {
				parts[index] = ":id"
			}
		}
	}
	return strings.Join(parts, "/")
}

type metricsCountingBody struct {
	io.ReadCloser
	count *atomic.Int64
}

func (b *metricsCountingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.count.Add(int64(n))
	return n, err
}

type metricsResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (w *metricsResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *metricsResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *metricsResponseWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(data)
	w.bytes += int64(n)
	return n, err
}

func (w *metricsResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *metricsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *metricsResponseWriter) Push(target string, options *http.PushOptions) error {
	if pusher, ok := w.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (w *metricsState) prometheusHandler() http.Handler {
	return promhttp.HandlerFor(w.registry, promhttp.HandlerOpts{ErrorHandling: promhttp.HTTPErrorOnError})
}

func (w *metricsState) lokiResponse() map[string]any {
	if w.lokiStatusProvider != nil {
		return w.lokiStatusProvider()
	}
	return map[string]any{
		"enabled":           false,
		"state":             "disabled",
		"queue_depth":       0,
		"last_success_at":   nil,
		"last_failure_code": nil,
	}
}

func metricsDashboard() map[string]any {
	type panelDefinition struct {
		id, x, y int
		title    string
		queries  []string
	}
	definitions := []panelDefinition{
		{1, 0, 0, "HTTP request rate and errors", []string{"sum by (status) (rate(usenexus_http_requests_total[$__rate_interval]))", "sum(rate(usenexus_http_requests_total{status=~\"5..\"}[$__rate_interval])) / sum(rate(usenexus_http_requests_total[$__rate_interval]))"}},
		{2, 12, 0, "HTTP request latency", []string{"histogram_quantile(0.50, sum by (le) (rate(usenexus_http_request_duration_seconds_bucket[$__rate_interval])))", "histogram_quantile(0.95, sum by (le) (rate(usenexus_http_request_duration_seconds_bucket[$__rate_interval])))", "histogram_quantile(0.99, sum by (le) (rate(usenexus_http_request_duration_seconds_bucket[$__rate_interval])))"}},
		{3, 0, 8, "HTTP request and response sizes", []string{"histogram_quantile(0.95, sum by (le) (rate(usenexus_http_request_size_bytes_bucket[$__rate_interval])))", "histogram_quantile(0.95, sum by (le) (rate(usenexus_http_response_size_bytes_bucket[$__rate_interval])))"}},
		{4, 12, 8, "Database activity", []string{"sum(rate(usenexus_db_queries_total[$__rate_interval]))", "sum(rate(usenexus_db_errors_total[$__rate_interval]))", "usenexus_db_busy_total"}},
		{5, 0, 16, "Database connections", []string{"usenexus_db_connections_open", "usenexus_db_connections_in_use"}},
		{6, 12, 16, "Cache activity and size", []string{"sum by (cache) (rate(usenexus_cache_hits_total[$__rate_interval]))", "sum by (cache) (rate(usenexus_cache_misses_total[$__rate_interval]))", "sum by (cache) (rate(usenexus_cache_evictions_total[$__rate_interval]))", "usenexus_cache_size", "usenexus_cache_bytes"}},
		{7, 0, 24, "Scheduler health", []string{"sum by (task, status) (rate(usenexus_scheduler_tasks_total[$__rate_interval]))", "usenexus_scheduler_task_duration_seconds", "usenexus_scheduler_tasks_running", "usenexus_scheduler_last_run_timestamp"}},
		{8, 12, 24, "System resources", []string{"usenexus_system_cpu_usage_percent", "usenexus_system_memory_usage_percent", "usenexus_system_memory_used_bytes", "usenexus_system_memory_total_bytes", "usenexus_system_disk_usage_percent", "usenexus_system_disk_used_bytes", "usenexus_system_disk_total_bytes"}},
		{9, 0, 32, "Go runtime", []string{"usenexus_go_goroutines", "usenexus_go_mem_alloc_bytes", "usenexus_go_mem_sys_bytes", "usenexus_go_gc_runs_total", "usenexus_go_gc_pause_total_seconds"}},
		{10, 12, 32, "Authentication", []string{"sum by (method, status) (rate(usenexus_auth_attempts_total[$__rate_interval]))", "usenexus_auth_sessions_active"}},
		{11, 0, 40, "Users and API tokens", []string{"usenexus_users_total", "usenexus_users_active", "usenexus_api_tokens_active", "usenexus_subscriptions_total"}},
		{12, 12, 40, "usenexus activity", []string{"usenexus_groups_total", "usenexus_articles_total", "usenexus_delivery_queue_depth", "usenexus_app_uptime_seconds", "usenexus_app_start_timestamp"}},
	}
	elements := make(map[string]any, len(definitions))
	layoutItems := make([]map[string]any, 0, len(definitions))
	for _, definition := range definitions {
		queries := make([]map[string]any, 0, len(definition.queries))
		for index, expression := range definition.queries {
			queries = append(queries, map[string]any{"kind": "PanelQuery", "spec": map[string]any{
				"refId": string(rune('A' + index)), "hidden": false,
				"query": map[string]any{"kind": "DataQuery", "group": "prometheus", "version": "v0", "datasource": map[string]string{"name": "${datasource}"}, "spec": map[string]string{"expr": expression}},
			}})
		}
		name := fmt.Sprintf("panel-%d", definition.id)
		elements[name] = map[string]any{"kind": "Panel", "spec": map[string]any{
			"id": definition.id, "title": definition.title, "description": "", "links": []any{},
			"data":      map[string]any{"kind": "QueryGroup", "spec": map[string]any{"queries": queries, "transformations": []any{}, "queryOptions": map[string]any{}}},
			"vizConfig": map[string]any{"kind": "VizConfig", "group": "timeseries", "version": "13.0.0", "spec": map[string]any{"options": map[string]any{}, "fieldConfig": map[string]any{"defaults": map[string]any{}, "overrides": []any{}}}},
		}}
		layoutItems = append(layoutItems, map[string]any{"kind": "GridLayoutItem", "spec": map[string]any{
			"x": definition.x, "y": definition.y, "width": 12, "height": 8,
			"element": map[string]string{"kind": "ElementReference", "name": name},
		}})
	}
	return map[string]any{
		"apiVersion": "dashboard.grafana.app/v2", "kind": "Dashboard",
		"metadata": map[string]any{"name": "usenexus"},
		"spec": map[string]any{
			"title": "usenexus", "description": "usenexus service, runtime, database, scheduler, and business metrics.", "tags": []string{"usenexus", "metrics"},
			"cursorSync": "Off", "preload": false, "editable": true, "links": []any{},
			"annotations": []any{},
			"variables": []any{map[string]any{"kind": "DatasourceVariable", "spec": map[string]any{
				"name": "datasource", "pluginId": "prometheus", "refresh": "onDashboardLoad", "regex": "",
				"current": map[string]string{"text": "Prometheus", "value": "Prometheus"}, "options": []any{},
				"multi": false, "includeAll": false, "hide": "dontHide", "skipUrlSync": false, "allowCustomValue": true,
			}}},
			"timeSettings": map[string]any{"from": "now-6h", "to": "now", "timezone": "browser", "autoRefresh": "30s", "autoRefreshIntervals": []string{"5s", "10s", "30s", "1m", "5m", "15m", "30m", "1h", "2h", "1d"}, "hideTimepicker": false, "fiscalYearStartMonth": 0},
			"elements":     elements,
			"layout":       map[string]any{"kind": "GridLayout", "spec": map[string]any{"items": layoutItems}},
		},
	}
}

func writeMetricsJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, "metrics unavailable", http.StatusInternalServerError)
	}
}

func (a *App) refreshMetricsForService(service string, w http.ResponseWriter, r *http.Request) {
	switch service {
	case "prometheus":
		a.metricsState.prometheusHandler().ServeHTTP(w, r)
	case "grafana":
		writeMetricsJSON(w, metricsDashboard())
	case "loki":
		writeMetricsJSON(w, a.metricsState.lokiResponse())
	default:
		http.NotFound(w, r)
	}
}
