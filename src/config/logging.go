package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func validateLogFiles(settings ServerLogsConfig) error {
	if settings.Defaults.Rotate == "" || !validAuditRotation(settings.Defaults.Rotate) {
		return errors.New("server.logs.defaults.rotate must be a supported rotation policy")
	}
	if settings.Defaults.Keep == "" || !validAuditRetention(settings.Defaults.Keep) {
		return errors.New("server.logs.defaults.keep must be a supported retention policy")
	}
	accessFile := configuredLogFilename(settings.Access.Filename, "access.log")
	errorFile := configuredLogFilename(settings.Error.Filename, "error.log")
	if err := validLogFilename(accessFile); err != nil {
		return fmt.Errorf("log.access.file: %w", err)
	}
	if err := validLogFilename(errorFile); err != nil {
		return fmt.Errorf("log.error.file: %w", err)
	}
	if accessFile == errorFile || accessFile == "server.log" || errorFile == "server.log" || accessFile == "security.log" || errorFile == "security.log" || accessFile == "debug.log" || errorFile == "debug.log" || accessFile == settings.Audit.Filename || errorFile == settings.Audit.Filename {
		return errors.New("log file names must be unique")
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

func configuredLogFilename(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func validLogFilename(value string) error {
	if value == "" || value == "." || value == ".." || filepath.Base(value) != value || strings.ContainsAny(value, "/\\\x00\r\n\t") || strings.HasSuffix(value, ".anchor") {
		return errors.New("must be a safe file name inside log.dir")
	}
	if len(value) > 64 {
		return errors.New("must be at most 64 characters")
	}
	for _, character := range value {
		if (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '.' && character != '_' && character != '-' {
			return errors.New("must contain only letters, digits, period, underscore, and hyphen")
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
