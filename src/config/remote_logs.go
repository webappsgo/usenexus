package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ValidateRemoteLogs validates the optional asynchronous logging destinations.
func ValidateRemoteLogs(settings RemoteLogsConfig) error {
	if err := validateLokiLog(settings.Loki); err != nil {
		return err
	}
	return validateSyslogLog(settings.Syslog)
}

func validateLokiLog(settings LokiLogConfig) error {
	if !settings.Enabled {
		return nil
	}
	parsed, err := url.ParseRequestURI(settings.PushURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || !strings.HasSuffix(parsed.Path, "/loki/api/v1/push") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("server.logs.remote.loki.push_url must be an HTTP(S) Loki push URL ending in /loki/api/v1/push without embedded credentials or query data")
	}
	if settings.Auth.Type != "none" && settings.Auth.Type != "bearer" && settings.Auth.Type != "basic" {
		return errors.New("server.logs.remote.loki.auth.type must be none, bearer, or basic")
	}
	switch settings.Auth.Type {
	case "none":
		if settings.Auth.BearerToken != "" || settings.Auth.Username != "" || settings.Auth.Password != "" {
			return errors.New("server.logs.remote.loki credentials require bearer or basic authentication")
		}
	case "bearer":
		if strings.TrimSpace(settings.Auth.BearerToken) == "" || settings.Auth.Username != "" || settings.Auth.Password != "" {
			return errors.New("server.logs.remote.loki bearer authentication requires only a bearer token")
		}
	case "basic":
		if strings.TrimSpace(settings.Auth.Username) == "" || settings.Auth.Password == "" || settings.Auth.BearerToken != "" {
			return errors.New("server.logs.remote.loki basic authentication requires a username and password")
		}
	}
	if settings.BatchSize < 1 || settings.BatchSize > 10000 || settings.QueueCapacity < settings.BatchSize || settings.QueueCapacity > 1000000 {
		return errors.New("server.logs.remote.loki batch_size and queue_capacity are outside supported bounds")
	}
	interval, err := time.ParseDuration(settings.FlushInterval)
	if err != nil || interval < 100*time.Millisecond || interval > 5*time.Minute {
		return errors.New("server.logs.remote.loki.flush_interval must be between 100ms and 5m")
	}
	for key, value := range settings.Labels {
		if key != "service" && key != "environment" && key != "level" {
			return fmt.Errorf("server.logs.remote.loki.labels.%s is not a supported low-cardinality label", key)
		}
		if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "{}\r\n") {
			return fmt.Errorf("server.logs.remote.loki.labels.%s must be a static non-empty value", key)
		}
	}
	return nil
}

func validateSyslogLog(settings SyslogLogConfig) error {
	if !settings.Enabled {
		return nil
	}
	if settings.Transport != "udp" && settings.Transport != "tcp" && settings.Transport != "tls" {
		return errors.New("server.logs.remote.syslog.transport must be udp, tcp, or tls")
	}
	if len(settings.AppName) == 0 || len(settings.AppName) > 48 || strings.TrimSpace(settings.AppName) != settings.AppName || strings.ContainsAny(settings.AppName, " \t\r\n[]") || !isASCIIPrintable(settings.AppName) {
		return errors.New("server.logs.remote.syslog.app_name must be a non-empty RFC 5424 token")
	}
	if !validSyslogFacility(settings.Facility) {
		return errors.New("server.logs.remote.syslog.facility is not a recognized syslog facility")
	}
	if err := validateSyslogAddress(settings.Address); err != nil {
		return err
	}
	if settings.Transport != "tls" && (settings.TLS.CAFile != "" || settings.TLS.ClientCertFile != "" || settings.TLS.ClientKeyFile != "") {
		return errors.New("server.logs.remote.syslog TLS files require transport tls")
	}
	if (settings.TLS.ClientCertFile == "") != (settings.TLS.ClientKeyFile == "") {
		return errors.New("server.logs.remote.syslog TLS client certificate and key must be configured together")
	}
	for _, name := range []string{settings.TLS.CAFile, settings.TLS.ClientCertFile, settings.TLS.ClientKeyFile} {
		if name != "" && (!filepath.IsLocal(name) || filepath.Clean(name) != name) {
			return errors.New("server.logs.remote.syslog TLS file paths must remain inside config_dir/ssl")
		}
	}
	return nil
}

func isASCIIPrintable(value string) bool {
	for _, character := range value {
		if character < 33 || character > 126 {
			return false
		}
	}
	return true
}

func validateSyslogAddress(address string) error {
	if strings.TrimSpace(address) == "" || strings.ContainsAny(address, " \t\r\n") {
		return errors.New("server.logs.remote.syslog.address must contain a host and optional port")
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		if host == "" || port == "" {
			return errors.New("server.logs.remote.syslog.address must contain a host and valid port")
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return errors.New("server.logs.remote.syslog.address port is invalid")
		}
		return nil
	}
	if strings.Contains(address, ":") && net.ParseIP(strings.Trim(address, "[]")) == nil {
		return errors.New("server.logs.remote.syslog.address must be a host or host:port")
	}
	return nil
}

func validSyslogFacility(facility string) bool {
	switch facility {
	case "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7":
		return true
	default:
		return false
	}
}
