package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

type SchedulerConfig struct {
	Timezone      string                         `yaml:"timezone"`
	CatchUpWindow string                         `yaml:"catch_up_window"`
	Tasks         map[string]SchedulerTaskConfig `yaml:"-"`
}

type SchedulerTaskConfig struct {
	Schedule    string `yaml:"schedule"`
	Enabled     bool   `yaml:"enabled"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

func (settings *SchedulerConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("scheduler settings must be a mapping")
	}
	if settings.Tasks == nil {
		settings.Tasks = make(map[string]SchedulerTaskConfig)
	}
	knownTasks := DefaultSchedulerConfig().Tasks
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		switch key.Value {
		case "timezone":
			if value.Tag != "!!null" {
				if err := value.Decode(&settings.Timezone); err != nil {
					return err
				}
			}
		case "catch_up_window":
			if value.Tag != "!!null" {
				if err := value.Decode(&settings.CatchUpWindow); err != nil {
					return err
				}
			}
		default:
			if _, known := knownTasks[key.Value]; !known || value.Tag == "!!null" {
				continue
			}
			task := settings.Tasks[key.Value]
			if err := value.Decode(&task); err != nil {
				return fmt.Errorf("scheduler task %s: %w", key.Value, err)
			}
			settings.Tasks[key.Value] = task
		}
	}
	return nil
}

func (settings SchedulerConfig) MarshalYAML() (any, error) {
	values := map[string]any{
		"timezone":        settings.Timezone,
		"catch_up_window": settings.CatchUpWindow,
	}
	for name, task := range settings.Tasks {
		values[name] = task
	}
	return values, nil
}

func DefaultSchedulerConfig() SchedulerConfig {
	return SchedulerConfig{
		Timezone:      "America/New_York",
		CatchUpWindow: "1h",
		Tasks: map[string]SchedulerTaskConfig{
			"custom_domain_verification": {Schedule: "*/15 * * * *", Enabled: true},
			"custom_domain_ssl_renewal":  {Schedule: "0 4 * * *", Enabled: true},
			"custom_domain_cleanup":      {Schedule: "0 5 * * *", Enabled: true},
			"ssl_renewal":                {Schedule: "0 3 * * *", Enabled: true},
			"geoip_update":               {Schedule: "0 3 * * 0", Enabled: true},
			"blocklist_update":           {Schedule: "0 4 * * *", Enabled: true, RetryOnFail: true, RetryDelay: "1h"},
			"ip_block_cleanup":           {Schedule: "@every 1m", Enabled: true},
			"security_cleanup":           {Schedule: "30 3 * * *", Enabled: true},
			"privacy_request_worker":     {Schedule: "@every 1m", Enabled: true, RetryOnFail: true, RetryDelay: "1m"},
			"privacy_request_cleanup":    {Schedule: "45 3 * * *", Enabled: true},
			"user_activity_cleanup":      {Schedule: "15 4 * * *", Enabled: true},
			"keyserver_retry":            {Schedule: "@every 15m", Enabled: true},
			"peer_feed_retry":            {Schedule: "@every 1m", Enabled: true, RetryOnFail: true, RetryDelay: "1m"},
			"webhook_delivery":           {Schedule: "@every 1m", Enabled: true, RetryOnFail: true, RetryDelay: "1m"},
			"digest_delivery":            {Schedule: "@every 15m", Enabled: true, RetryOnFail: true, RetryDelay: "15m"},
			"cve_update":                 {Schedule: "0 5 * * *", Enabled: true, RetryOnFail: true, RetryDelay: "5m"},
			"update_check":               {Schedule: "0 6 * * *", Enabled: true},
			"public_ip_refresh":          {Schedule: "@every 12h", Enabled: true},
			"database_check":             {Schedule: "@every 1m", Enabled: true},
			"disk_check":                 {Schedule: "@every 5m", Enabled: true},
			"session_cleanup":            {Schedule: "@every 15m", Enabled: true},
			"token_cleanup":              {Schedule: "@every 15m", Enabled: true},
			"article_expiry":             {Schedule: "0 1 * * *", Enabled: true},
			"log_rotation":               {Schedule: "0 0 * * *", Enabled: true},
			"backup_daily":               {Schedule: "0 2 * * *", Enabled: true},
			"backup_hourly":              {Schedule: "@hourly", Enabled: false},
			"healthcheck_self":           {Schedule: "@every 5m", Enabled: true},
			"tor_health":                 {Schedule: "@every 10m", Enabled: true},
			"i2p_health":                 {Schedule: "@every 10m", Enabled: true},
			"cluster_heartbeat":          {Schedule: "@every 30s", Enabled: true},
		},
	}
}

func NormalizeSchedulerTaskConfig(settings SchedulerTaskConfig) SchedulerTaskConfig {
	if settings.Timeout == "" {
		settings.Timeout = "1h"
	}
	return settings
}
