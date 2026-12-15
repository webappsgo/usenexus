package config

import (
	"errors"
	"fmt"
	"strings"
)

func validateLogFiles(settings ServerLogsConfig) error {
	if settings.Defaults.Rotate == "" || !validAuditRotation(settings.Defaults.Rotate) {
		return errors.New("server.logs.defaults.rotate must be a supported rotation policy")
	}
	if settings.Defaults.Keep == "" || !validAuditRetention(settings.Defaults.Keep) {
		return errors.New("server.logs.defaults.keep must be a supported retention policy")
	}
	for _, item := range []struct {
		name     string
		settings LogFileConfig
		formats  []string
	}{{"access", settings.Access, []string{"apache", "nginx", "json", "custom"}}, {"server", settings.Server, []string{"text", "json"}}, {"error", settings.Error, []string{"text", "json"}}, {"security", settings.Security, []string{"fail2ban", "syslog", "cef", "json", "text"}}, {"debug", settings.Debug, []string{"text", "json"}}} {
		validFormat := false
		for _, format := range item.formats {
			validFormat = validFormat || item.settings.Format == format
		}
		if !validFormat {
			return fmt.Errorf("server.logs.%s.format is unsupported", item.name)
		}
		if item.settings.Rotate != "" && !validAuditRotation(item.settings.Rotate) {
			return fmt.Errorf("server.logs.%s.rotate is unsupported", item.name)
		}
		if item.settings.Keep != "" && !validAuditRetention(item.settings.Keep) {
			return fmt.Errorf("server.logs.%s.keep is unsupported", item.name)
		}
		if item.settings.Format == "custom" {
			format := item.settings.Custom
			if format == "" {
				format = settings.Defaults.Custom
			}
			if err := validateAccessFormat(format); err != nil {
				return fmt.Errorf("server.logs.%s: %w", item.name, err)
			}
		}
	}
	return nil
}

func validateAccessFormat(format string) error {
	if strings.TrimSpace(format) == "" {
		return errors.New("custom access format must not be empty")
	}
	allowed := map[string]bool{"time": true, "date": true, "datetime": true, "remote_ip": true, "method": true, "path": true, "query": true, "status": true, "bytes": true, "latency": true, "latency_ms": true, "user_agent": true, "referer": true, "request_id": true, "fqdn": true, "protocol": true, "tls_version": true, "country": true, "asn": true}
	for offset := 0; offset < len(format); offset++ {
		if format[offset] == '}' {
			return errors.New("custom access format contains an unmatched closing brace")
		}
		if format[offset] != '{' {
			continue
		}
		end := strings.IndexByte(format[offset+1:], '}')
		if end < 0 {
			return errors.New("custom access format contains an unmatched opening brace")
		}
		variable := format[offset+1 : offset+1+end]
		if strings.ContainsAny(variable, "{}") {
			return errors.New("custom access format variables cannot be nested")
		}
		if !allowed[variable] {
			return fmt.Errorf("custom access format variable %q is unsupported", variable)
		}
		offset += end + 1
	}
	return nil
}
