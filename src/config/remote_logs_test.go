package config

import (
	"strings"
	"testing"
)

func TestDefaultRemoteLogsAreDisabledAndValid(t *testing.T) {
	settings := DefaultRemoteLogsConfig()
	if settings.Loki.Enabled || settings.Syslog.Enabled {
		t.Fatal("remote logging must be disabled by default")
	}
	if err := ValidateRemoteLogs(settings); err != nil {
		t.Fatalf("default remote logging config rejected: %v", err)
	}
}

func TestValidateLokiLog(t *testing.T) {
	settings := DefaultRemoteLogsConfig()
	settings.Loki.Enabled = true
	settings.Loki.PushURL = "https://logs.example.test/loki/api/v1/push"
	for name, mutate := range map[string]func(*LokiLogConfig){
		"url path":                 func(cfg *LokiLogConfig) { cfg.PushURL = "https://logs.example.test/api/push" },
		"embedded credentials":     func(cfg *LokiLogConfig) { cfg.PushURL = "https://user:secret@logs.example.test/loki/api/v1/push" },
		"unknown label":            func(cfg *LokiLogConfig) { cfg.Labels["request_id"] = "static" },
		"low batch bound":          func(cfg *LokiLogConfig) { cfg.BatchSize = 0 },
		"queue smaller than batch": func(cfg *LokiLogConfig) { cfg.QueueCapacity = 10 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := settings
			invalid.Loki.Labels = map[string]string{"service": "usenexus"}
			mutate(&invalid.Loki)
			if err := ValidateRemoteLogs(invalid); err == nil {
				t.Fatal("invalid Loki configuration accepted")
			}
		})
	}
	settings.Loki.Auth = LokiAuthConfig{Type: "bearer", BearerToken: "token"}
	if err := ValidateRemoteLogs(settings); err != nil {
		t.Fatalf("valid bearer config rejected: %v", err)
	}
	settings.Loki.Auth = LokiAuthConfig{Type: "basic", Username: "user", Password: "pass"}
	if err := ValidateRemoteLogs(settings); err != nil {
		t.Fatalf("valid basic config rejected: %v", err)
	}
}

func TestValidateSyslogLog(t *testing.T) {
	settings := DefaultRemoteLogsConfig()
	settings.Syslog.Enabled = true
	settings.Syslog.Address = "logs.example.test"
	if err := ValidateRemoteLogs(settings); err != nil {
		t.Fatalf("valid UDP syslog config rejected: %v", err)
	}
	settings.Syslog.Transport = "tls"
	settings.Syslog.Address = "[2001:db8::1]:6514"
	settings.Syslog.TLS.ClientCertFile = "client.crt"
	settings.Syslog.TLS.ClientKeyFile = "client.key"
	if err := ValidateRemoteLogs(settings); err != nil {
		t.Fatalf("valid TLS syslog config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*SyslogLogConfig){
		"unknown transport":          func(cfg *SyslogLogConfig) { cfg.Transport = "http" },
		"path traversal":             func(cfg *SyslogLogConfig) { cfg.TLS.CAFile = "../outside.pem" },
		"certificate without key":    func(cfg *SyslogLogConfig) { cfg.TLS.ClientKeyFile = "" },
		"invalid facility":           func(cfg *SyslogLogConfig) { cfg.Facility = "unknown" },
		"invalid address":            func(cfg *SyslogLogConfig) { cfg.Address = "host:99999" },
		"invalid application name":   func(cfg *SyslogLogConfig) { cfg.AppName = "bad name" },
		"oversized application name": func(cfg *SyslogLogConfig) { cfg.AppName = strings.Repeat("a", 49) },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := settings
			mutate(&invalid.Syslog)
			if err := ValidateRemoteLogs(invalid); err == nil {
				t.Fatal("invalid syslog configuration accepted")
			}
		})
	}
}
