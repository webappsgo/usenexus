package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	goruntime "runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	appmode "github.com/webappsgo/usenexus/src/mode"
	"github.com/webappsgo/usenexus/src/server/overlay"
)

type healthCheck struct {
	key      string
	critical bool
	check    func(context.Context) string
}

type healthRegistry struct {
	mu      sync.RWMutex
	checks  []healthCheck
	results map[string]string
}

type healthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type healthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type healthCluster struct {
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	NodeCount int      `json:"node_count,omitempty"`
	Role      string   `json:"role,omitempty"`
}

type healthOverlay struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state,omitempty"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider,omitempty"`
}

type cacheFeature struct {
	Fallback bool `json:"fallback"`
}

type databaseHealthFeature struct {
	Fallback bool `json:"fallback"`
}

type healthFeatures struct {
	Tor           healthOverlay         `json:"tor"`
	I2P           healthOverlay         `json:"i2p"`
	Database      databaseHealthFeature `json:"database"`
	Cache         cacheFeature          `json:"cache"`
	GeoIP         bool                  `json:"geoip"`
	MultiUser     bool                  `json:"multi_user"`
	Organizations bool                  `json:"organizations"`
	CustomDomains bool                  `json:"custom_domains"`
}

type healthStats struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int64 `json:"active_connections"`
}

type healthResponse struct {
	Project         healthProject       `json:"project"`
	Status          string              `json:"status"`
	DegradedReasons []string            `json:"degraded_reasons,omitempty"`
	PendingRestart  bool                `json:"pending_restart,omitempty"`
	RestartReason   []string            `json:"restart_reason,omitempty"`
	Version         string              `json:"version"`
	GoVersion       string              `json:"go_version"`
	Build           healthBuild         `json:"build"`
	Uptime          string              `json:"uptime"`
	Mode            string              `json:"mode"`
	Timestamp       time.Time           `json:"timestamp"`
	Cluster         healthCluster       `json:"cluster"`
	Features        healthFeatures      `json:"features"`
	Checks          orderedHealthChecks `json:"checks"`
	Stats           healthStats         `json:"stats"`
}

func (a *App) buildHealthResponse() healthResponse {
	now := time.Now().UTC()
	currentConfig := a.configSnapshot()
	if currentConfig.Server.OperatorTokenInvalid {
		a.healthRegistry.set("server_token", "degraded")
	} else {
		a.healthRegistry.set("server_token", "ok")
	}
	settings := a.geoIPSettings()
	checks, status := a.healthRegistry.snapshot(map[string]bool{"geoip_country": settings.Enabled, "geoip_city": settings.Enabled, "geoip_asn": settings.Enabled})
	databaseFallback := a.Store != nil && a.Store.IsDegraded()
	if databaseFallback {
		checks["database"] = "degraded"
		if status != "maintenance" && status != "shutting_down" {
			status = "degraded"
		}
	}
	configurationDegradedReason := ""
	for _, warning := range currentConfig.Warnings {
		if !strings.HasPrefix(warning, "configuration health degraded:") {
			continue
		}
		configurationDegradedReason = "configuration_migration_failed"
		if strings.Contains(warning, "conflicting legacy DNS provider aliases") {
			configurationDegradedReason = "legacy_dns_provider_conflict"
		}
		break
	}
	if configurationDegradedReason != "" {
		checks["configuration"] = "degraded"
		if status == "healthy" {
			status = "degraded"
		}
	}
	if a.blocklists != nil {
		for key, state := range a.blocklists.Health() {
			checks[key] = state
			if state == "degraded" && status == "healthy" {
				status = "degraded"
			}
		}
	}
	torStatus, i2pStatus := overlay.Status{State: "disabled"}, overlay.Status{State: "disabled", Provider: "none"}
	if a.overlayManager != nil {
		torStatus, i2pStatus = a.overlayManager.Snapshot()
	}
	torFeature := healthOverlay{Status: "disabled"}
	if torStatus.Enabled {
		torFeature = healthOverlay{Enabled: true, Running: torStatus.Running, Status: overlayHealthStatus(torStatus.State)}
		if torStatus.Running && a.configSnapshot().Server.Tor.Expose {
			torFeature.Hostname = torStatus.Hostname
		}
		if torFeature.Status == "unavailable" {
			checks["tor"] = "degraded"
			if status != "unhealthy" && status != "maintenance" && status != "shutting_down" {
				status = "degraded"
			}
		} else {
			checks["tor"] = "ok"
		}
	}
	i2pFeature := healthOverlay{State: "disabled", Status: "disabled", Provider: "none"}
	if i2pStatus.State == "no_provider" {
		i2pFeature.State = "no_provider"
	}
	if i2pStatus.Enabled {
		i2pFeature = healthOverlay{Enabled: true, Running: i2pStatus.Running, State: i2pStatus.State, Status: overlayHealthStatus(i2pStatus.State), Provider: i2pStatus.Provider}
		if i2pStatus.Running && a.configSnapshot().Server.I2P.Expose {
			i2pFeature.Hostname = i2pStatus.Hostname
		}
		if i2pFeature.Status == "unavailable" {
			checks["i2p"] = "degraded"
			if status != "unhealthy" && status != "maintenance" && status != "shutting_down" {
				status = "degraded"
			}
		} else {
			checks["i2p"] = "ok"
		}
	}
	features := healthFeatures{
		Tor: torFeature, I2P: i2pFeature,
		Database: databaseHealthFeature{Fallback: databaseFallback},
		Cache:    a.cacheFallbackFeature(),
		GeoIP:    settings.Enabled, MultiUser: a.configSnapshot().Users.Enabled,
		Organizations: a.configSnapshot().Server.Orgs.Enabled,
		CustomDomains: a.configSnapshot().Server.Features.CustomDomains.MaxDomainsPerUser > 0 || a.configSnapshot().Server.Features.CustomDomains.MaxDomainsPerOrg > 0,
	}
	total, lastDay, active := a.metricsState.requestStats(now)
	if a.activeConnectionCount != nil {
		active = a.activeConnectionCount()
	}
	pendingRestart, restartReason := a.pendingRestartState()
	degradedReasons := make([]string, 0, 1)
	if configurationDegradedReason != "" {
		degradedReasons = append(degradedReasons, configurationDegradedReason)
	}
	if currentConfig.Server.OperatorTokenInvalid {
		degradedReasons = append(degradedReasons, "server_token_invalid")
	}
	if databaseFallback {
		degradedReasons = append(degradedReasons, "database_fallback")
	}
	if a.restoreMaintenance.Load() {
		status = "maintenance"
	}
	if pendingRestart && status == "healthy" {
		status = "restart_required"
	}
	return healthResponse{
		Project: healthProject{
			Name: "usenexus", Tagline: "Usenet and mailing-list bridge",
			Description: "A self-hosted news server that bridges Usenet and mailing-list workflows.",
		},
		Status: status, DegradedReasons: degradedReasons, Version: nonempty(a.version, "devel"), GoVersion: goruntime.Version(),
		Build:  healthBuild{Commit: nonempty(a.commitID, "N/A"), Date: nonempty(a.buildDate, "N/A")},
		Uptime: formatHealthUptime(time.Since(a.started)), Mode: appmode.FormatAppModeLabel(currentConfig.Server.Mode, currentConfig.Server.DebugEnabled), Timestamp: now,
		PendingRestart: pendingRestart, RestartReason: restartReason,
		Cluster: healthCluster{Enabled: false}, Features: features,
		Checks: a.healthRegistry.ordered(checks), Stats: healthStats{RequestsTotal: total, Requests24h: lastDay, ActiveConns: active},
	}
}

// HealthStatus returns the current aggregated health state for internal callers.
func (a *App) HealthStatus() string {
	return a.buildHealthResponse().Status
}

func overlayHealthStatus(state string) string {
	switch state {
	case "starting", "building":
		return "starting"
	case "healthy", "running":
		return "healthy"
	case "unavailable", "error":
		return "unavailable"
	default:
		return "disabled"
	}
}

func formatHealthUptime(value time.Duration) string {
	if value < 0 {
		value = 0
	}
	days := int(value / (24 * time.Hour))
	value %= 24 * time.Hour
	hours := int(value / time.Hour)
	value %= time.Hour
	minutes := int(value / time.Minute)
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d days", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d hours", hours))
	}
	if minutes > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%d minutes", minutes))
	}
	return strings.Join(parts, " ")
}

func newHealthRegistry() *healthRegistry {
	return &healthRegistry{results: make(map[string]string)}
}

func nonempty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func (registry *healthRegistry) register(key string, critical bool, check func(context.Context) string) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for _, existing := range registry.checks {
		if existing.key == key {
			return
		}
	}
	registry.checks = append(registry.checks, healthCheck{key: key, critical: critical, check: check})
}

func (registry *healthRegistry) set(key, status string) {
	if status != "ok" && status != "degraded" && status != "error" {
		status = "error"
	}
	registry.mu.Lock()
	registry.results[key] = status
	registry.mu.Unlock()
}

func (registry *healthRegistry) refresh(ctx context.Context) {
	registry.mu.RLock()
	checks := append([]healthCheck(nil), registry.checks...)
	registry.mu.RUnlock()
	results := make(map[string]string, len(checks))
	for _, check := range checks {
		if check.check == nil {
			continue
		}
		checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		status := check.check(checkCtx)
		cancel()
		if status != "ok" && status != "degraded" && status != "error" {
			status = "error"
		}
		results[check.key] = status
	}
	registry.mu.Lock()
	for key, status := range results {
		registry.results[key] = status
	}
	registry.mu.Unlock()
}

type orderedHealthChecks struct {
	values map[string]string
	order  []string
}

func (checks orderedHealthChecks) MarshalJSON() ([]byte, error) {
	var output bytes.Buffer
	output.WriteByte('{')
	ordered := []string{"database", "cache", "disk", "scheduler", "cluster", "tor", "i2p"}
	seen := make(map[string]bool, len(checks.values))
	first := true
	write := func(key string) error {
		value, exists := checks.values[key]
		if !exists || seen[key] {
			return nil
		}
		if !first {
			output.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return err
		}
		encodedValue, err := json.Marshal(value)
		if err != nil {
			return err
		}
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
		seen[key] = true
		first = false
		return nil
	}
	for _, key := range ordered {
		if err := write(key); err != nil {
			return nil, err
		}
	}
	remaining := make([]string, 0, len(checks.values))
	queued := make(map[string]bool, len(checks.values))
	for _, key := range checks.order {
		if _, exists := checks.values[key]; exists && !seen[key] {
			remaining = append(remaining, key)
			queued[key] = true
		}
	}
	for key := range checks.values {
		if !seen[key] && !queued[key] {
			remaining = append(remaining, key)
		}
	}
	if len(checks.order) == 0 {
		sort.Strings(remaining)
	}
	for _, key := range remaining {
		if err := write(key); err != nil {
			return nil, err
		}
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

func (registry *healthRegistry) ordered(values map[string]string) orderedHealthChecks {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	order := make([]string, len(registry.checks))
	for index, check := range registry.checks {
		order[index] = check.key
	}
	return orderedHealthChecks{values: values, order: order}
}

func (registry *healthRegistry) snapshot(enabled map[string]bool) (map[string]string, string) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	results := make(map[string]string, len(registry.results))
	status := "healthy"
	criticalErrors := false
	checksByKey := make(map[string]healthCheck, len(registry.checks))
	for _, check := range registry.checks {
		checksByKey[check.key] = check
	}
	for key, value := range registry.results {
		if enabled != nil {
			if isEnabled, known := enabled[key]; known && !isEnabled {
				continue
			}
		}
		results[key] = value
		if value == "degraded" || value == "error" {
			status = "degraded"
			if value == "error" && checksByKey[key].critical {
				criticalErrors = true
			}
		}
	}
	if criticalErrors {
		status = "unhealthy"
	}
	return results, status
}

func diskHealthCheck(path string) func(context.Context) string {
	return func(context.Context) string {
		usage, err := disk.Usage(path)
		if err != nil {
			return "error"
		}
		if usage.UsedPercent >= 90 {
			return "degraded"
		}
		return "ok"
	}
}
