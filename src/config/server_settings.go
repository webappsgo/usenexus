package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type ServerAdminSettings struct {
	Address      string `json:"address"`
	Port         string `json:"port"`
	Mode         string `json:"mode"`
	FQDN         string `json:"fqdn"`
	Daemonize    bool   `json:"daemonize"`
	PIDFile      bool   `json:"pidfile"`
	ReadTimeout  string `json:"read_timeout"`
	WriteTimeout string `json:"write_timeout"`
	IdleTimeout  string `json:"idle_timeout"`
	LogLevel     string `json:"log_level"`
}

func ServerSettingsFromConfig(settings ServerConfig) ServerAdminSettings {
	port := settings.PortSpec
	if port == "" {
		port = fmt.Sprint(settings.Port)
		if settings.HTTPSPort > 0 && settings.HTTPSPort != settings.Port {
			port += "," + fmt.Sprint(settings.HTTPSPort)
		}
	}
	return ServerAdminSettings{Address: settings.Address, Port: port, Mode: settings.Mode, FQDN: settings.FQDN, Daemonize: settings.Daemonize, PIDFile: settings.PIDFile, ReadTimeout: settings.Limits.ReadTimeout, WriteTimeout: settings.Limits.WriteTimeout, IdleTimeout: settings.Limits.IdleTimeout, LogLevel: EffectiveLogLevel(settings.Logs.Level, settings.Mode)}
}

func ValidateServerLiveAdminSettings(settings ServerAdminSettings) error {
	if err := ValidateServerLimits(ServerLimitsConfig{ReadTimeout: settings.ReadTimeout, WriteTimeout: settings.WriteTimeout, IdleTimeout: settings.IdleTimeout}); err != nil {
		return err
	}
	if settings.LogLevel != "debug" && settings.LogLevel != "info" && settings.LogLevel != "warn" && settings.LogLevel != "error" {
		return errors.New("log level must be debug, info, warn, or error")
	}
	return nil
}

func ValidateServerAdminSettings(settings ServerAdminSettings) error {
	if _, _, _, err := ParsePortSpec(settings.Port); err != nil {
		return err
	}
	if settings.Mode != "production" && settings.Mode != "development" && settings.Mode != "debug" {
		return errors.New("mode must be production, development, or debug")
	}
	if strings.TrimSpace(settings.Address) == "" || strings.ContainsAny(settings.Address, "\x00\r\n") {
		return errors.New("listen address is required")
	}
	if settings.FQDN != "" {
		if strings.ContainsAny(settings.FQDN, " /\\\x00\r\n") {
			return errors.New("FQDN must be a hostname")
		}
		if net.ParseIP(settings.FQDN) == nil && (strings.Contains(settings.FQDN, "..") || strings.HasPrefix(settings.FQDN, ".") || strings.HasSuffix(settings.FQDN, ".")) {
			return errors.New("FQDN must be a fully qualified hostname")
		}
	}
	return nil
}

// SaveServerAdminSettings persists the exact general/process fields exposed by PART17.
func SaveServerAdminSettings(configPath string, settings ServerAdminSettings) error {
	if err := ValidateServerAdminSettings(settings); err != nil {
		return err
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("server configuration must contain a mapping")
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	setYAMLScalar(server, "address", settings.Address, "!!str")
	httpPort, _, dual, _ := ParsePortSpec(settings.Port)
	if dual {
		setYAMLScalar(server, "port", settings.Port, "!!str")
	} else {
		setYAMLScalar(server, "port", fmt.Sprint(httpPort), "!!int")
	}
	removeYAMLMapValue(server, "https_port")
	setYAMLScalar(server, "mode", settings.Mode, "!!str")
	setYAMLScalar(server, "fqdn", settings.FQDN, "!!str")
	setYAMLScalar(server, "daemonize", fmt.Sprint(settings.Daemonize), "!!bool")
	setYAMLScalar(server, "pidfile", fmt.Sprint(settings.PIDFile), "!!bool")
	return saveYAMLConfig(configPath, &document)
}

type ServerNetworkSettings struct {
	Address        string   `json:"address"`
	Port           int      `json:"port"`
	TrustedProxies []string `json:"trusted_proxies"`
	ClientIPHeader string   `json:"client_ip_header"`
}

func ValidateServerNetworkSettings(settings ServerNetworkSettings) error {
	if strings.TrimSpace(settings.Address) == "" || strings.ContainsAny(settings.Address, "\x00\r\n") {
		return errors.New("server.address is required")
	}
	if settings.Port < 1 || settings.Port > 65535 {
		return errors.New("server.port must be between 1 and 65535")
	}
	if len(settings.TrustedProxies) > 256 {
		return errors.New("proxy.trusted may contain at most 256 entries")
	}
	for _, proxy := range settings.TrustedProxies {
		if !validTrustedProxy(proxy) {
			return fmt.Errorf("proxy.trusted contains an invalid IP or CIDR: %q", proxy)
		}
	}
	if settings.ClientIPHeader != "" && settings.ClientIPHeader != "auto" && !validHTTPHeaderName(settings.ClientIPHeader) {
		return errors.New("proxy.ip_header must be auto or a valid HTTP header name")
	}
	return nil
}

func validHTTPHeaderName(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			continue
		}
		return false
	}
	return true
}

func SaveServerNetworkSettings(configPath string, settings ServerNetworkSettings) error {
	if err := ValidateServerNetworkSettings(settings); err != nil {
		return err
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("server configuration must contain a mapping")
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	root := document.Content[0]
	server := ensureYAMLMapValue(root, "server")
	setYAMLScalar(server, "address", strings.TrimSpace(settings.Address), "!!str")
	setYAMLScalar(server, "port", fmt.Sprint(settings.Port), "!!int")
	proxies := ensureYAMLMapValue(root, "proxy")
	additional := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, proxy := range settings.TrustedProxies {
		additional.Content = append(additional.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: strings.TrimSpace(proxy)})
	}
	setYAMLNode(proxies, "trusted", additional)
	header := settings.ClientIPHeader
	if header == "" {
		header = "auto"
	}
	setYAMLScalar(proxies, "ip_header", header, "!!str")
	return saveYAMLConfig(configPath, &document)
}
