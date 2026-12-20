package config

import (
	"errors"
	"fmt"
	"strconv"
)

// ValidateCustomAccessLogFormat validates variables supported by custom access logs.
func ValidateCustomAccessLogFormat(format string) error {
	return validateAccessFormat(format)
}

// ValidateLogFormatSelection validates one kind and format pair.
func ValidateLogFormatSelection(kind, format, custom string) error {
	allowed := map[string][]string{
		"access": {"apache", "nginx", "json", "custom"},
		"server": {"text", "json"}, "error": {"text", "json"}, "audit": {"json"},
		"security": {"fail2ban", "syslog", "cef", "json", "text"}, "debug": {"text", "json"},
	}
	for _, candidate := range allowed[kind] {
		if candidate == format {
			if format == "custom" {
				return ValidateCustomAccessLogFormat(custom)
			}
			return nil
		}
	}
	return errors.New("log kind or format is unsupported")
}

// ValidateServerLogSettings validates the administrator-editable log formats and syslog sink.
func ValidateServerLogSettings(settings ServerLogsConfig) error {
	if err := validateLogFiles(settings); err != nil {
		return err
	}
	if settings.Audit.Format != "json" {
		return errors.New("server.logs.audit.format supports json only")
	}
	return ValidateRemoteLogs(settings.Remote)
}

// SaveServerLogSettings persists editable log settings in the logs area file.
func SaveServerLogSettings(configPath string, settings ServerLogsConfig) error {
	if err := ValidateServerLogSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "logs.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	logs := ensureYAMLMapValue(server, "logs")
	setYAMLScalar(logs, "level", settings.Level, "!!str")
	defaults := ensureYAMLMapValue(logs, "defaults")
	setYAMLScalar(defaults, "custom", settings.Defaults.Custom, "!!str")
	setYAMLScalar(defaults, "rotate", settings.Defaults.Rotate, "!!str")
	setYAMLScalar(defaults, "keep", settings.Defaults.Keep, "!!str")
	setYAMLScalar(defaults, "compress", strconv.FormatBool(settings.Defaults.Compress), "!!bool")
	for _, item := range []struct {
		name string
		file LogFileConfig
	}{{"access", settings.Access}, {"server", settings.Server}, {"error", settings.Error}, {"security", settings.Security}, {"debug", settings.Debug}} {
		section := ensureYAMLMapValue(logs, item.name)
		setYAMLScalar(section, "format", item.file.Format, "!!str")
		setYAMLScalar(section, "custom", item.file.Custom, "!!str")
		setYAMLScalar(section, "rotate", item.file.Rotate, "!!str")
		setYAMLScalar(section, "keep", item.file.Keep, "!!str")
		removeYAMLMapValue(section, "compress")
		if item.file.Enabled == nil {
			removeYAMLMapValue(section, "enabled")
		} else {
			setYAMLScalar(section, "enabled", strconv.FormatBool(*item.file.Enabled), "!!bool")
		}
	}
	audit := ensureYAMLMapValue(logs, "audit")
	setYAMLScalar(audit, "format", settings.Audit.Format, "!!str")
	if settings.Audit.Compress == nil {
		removeYAMLMapValue(audit, "compress")
	} else {
		setYAMLScalar(audit, "compress", strconv.FormatBool(*settings.Audit.Compress), "!!bool")
	}
	remote := ensureYAMLMapValue(logs, "remote")
	syslog := ensureYAMLMapValue(remote, "syslog")
	setYAMLScalar(syslog, "enabled", strconv.FormatBool(settings.Remote.Syslog.Enabled), "!!bool")
	setYAMLScalar(syslog, "forward_debug", strconv.FormatBool(settings.Remote.Syslog.ForwardDebug), "!!bool")
	setYAMLScalar(syslog, "address", settings.Remote.Syslog.Address, "!!str")
	setYAMLScalar(syslog, "transport", settings.Remote.Syslog.Transport, "!!str")
	setYAMLScalar(syslog, "app_name", settings.Remote.Syslog.AppName, "!!str")
	setYAMLScalar(syslog, "facility", settings.Remote.Syslog.Facility, "!!str")
	tls := ensureYAMLMapValue(syslog, "tls")
	if settings.Remote.Syslog.TLS.VerifyPeer == nil {
		removeYAMLMapValue(tls, "verify_peer")
	} else {
		setYAMLScalar(tls, "verify_peer", strconv.FormatBool(*settings.Remote.Syslog.TLS.VerifyPeer), "!!bool")
	}
	setYAMLScalar(tls, "ca_file", settings.Remote.Syslog.TLS.CAFile, "!!str")
	setYAMLScalar(tls, "client_cert_file", settings.Remote.Syslog.TLS.ClientCertFile, "!!str")
	setYAMLScalar(tls, "client_key_file", settings.Remote.Syslog.TLS.ClientKeyFile, "!!str")
	if err := saveAreaDocument(configPath, "logs.yml", document); err != nil {
		return fmt.Errorf("save log settings: %w", err)
	}
	return nil
}
