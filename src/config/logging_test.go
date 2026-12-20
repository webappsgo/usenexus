package config

import "testing"

func TestDefaultLogFilePolicies(t *testing.T) {
	settings := Default().Server.Logs
	if settings.Defaults.Rotate != "weekly,50MB" || settings.Defaults.Keep != "none" || settings.Access.Format != "apache" || settings.Access.Rotate != "monthly" || settings.Server.Format != "text" || settings.Error.Format != "text" || settings.Security.Format != "fail2ban" || settings.Debug.Enabled == nil || *settings.Debug.Enabled || settings.Debug.Format != "text" {
		t.Fatalf("unexpected log file defaults: %+v", settings)
	}
	if err := validateLogFiles(settings); err != nil {
		t.Fatalf("default log files are invalid: %v", err)
	}
}

func TestValidateLogFilesRejectsUnknownFormatAndInvalidPolicies(t *testing.T) {
	base := Default().Server.Logs
	tests := map[string]func(*ServerLogsConfig){
		"unknown access format":   func(settings *ServerLogsConfig) { settings.Access.Format = "combined" },
		"bad rotation":            func(settings *ServerLogsConfig) { settings.Error.Rotate = "monthly,forever" },
		"bad retention":           func(settings *ServerLogsConfig) { settings.Security.Keep = "-1" },
		"unsafe access filename":  func(settings *ServerLogsConfig) { settings.Access.Filename = "../outside.log" },
		"duplicate log filenames": func(settings *ServerLogsConfig) { settings.Error.Filename = "access.log" },
		"empty inherited custom": func(settings *ServerLogsConfig) {
			settings.Access.Format = "custom"
			settings.Defaults.Custom = ""
		},
		"unknown custom token": func(settings *ServerLogsConfig) {
			settings.Access.Format = "custom"
			settings.Access.Custom = "{remote_ip} {secret}"
		},
		"unmatched brace": func(settings *ServerLogsConfig) {
			settings.Access.Format = "custom"
			settings.Access.Custom = "{remote_ip"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			settings := base
			mutate(&settings)
			if err := validateLogFiles(settings); err == nil {
				t.Fatal("invalid log configuration was accepted")
			}
		})
	}
}

func TestValidateAccessFormatAcceptsDeclaredVariables(t *testing.T) {
	if err := validateAccessFormat(`{datetime} {remote_ip} "{method} {path}?{query}" {status} {bytes} {latency} {latency_ms} {user_agent} {referer} {request_id} {fqdn} {protocol} {tls_version} {country} {asn}`); err != nil {
		t.Fatalf("declared custom format was rejected: %v", err)
	}
	if err := validateAccessFormat("extra}"); err == nil {
		t.Fatal("unmatched closing brace was accepted")
	}
}
