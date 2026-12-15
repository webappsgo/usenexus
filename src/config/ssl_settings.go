package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

func ValidateSSLSettings(settings SSLConfig) error {
	if _, err := normalizeLetsEncryptDomains(settings.LetsEncrypt.Domains); err != nil {
		return err
	}
	switch settings.MinVersion {
	case "TLS1.2", "TLS1.3":
	default:
		return errors.New("minimum TLS version must be TLS 1.2 or TLS 1.3")
	}
	if (settings.Cert == "") != (settings.Key == "") {
		return errors.New("certificate and private key must be configured together")
	}
	if settings.LetsEncrypt.Enabled {
		if _, err := mail.ParseAddress(settings.LetsEncrypt.Email); err != nil {
			return errors.New("a valid contact email is required for Let's Encrypt")
		}
		switch settings.LetsEncrypt.Challenge {
		case "http-01", "tls-alpn-01", "dns-01":
		default:
			return errors.New("the Let's Encrypt challenge must be http-01, tls-alpn-01, or dns-01")
		}
	}
	for _, value := range []string{settings.Cert, settings.Key} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("certificate paths cannot contain line breaks")
		}
	}
	return nil
}

func normalizeLetsEncryptDomains(domains []string) ([]string, error) {
	if len(domains) > 100 {
		return nil, errors.New("server.ssl.letsencrypt.domains may contain at most 100 host names")
	}
	normalized := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		host := strings.ToLower(strings.TrimSpace(domain))
		if host == "" || len(host) > 253 || net.ParseIP(host) != nil || !keyserverHostPattern.MatchString(host) {
			return nil, fmt.Errorf("server.ssl.letsencrypt.domains contains invalid host name %q", domain)
		}
		if _, exists := seen[host]; exists {
			return nil, fmt.Errorf("server.ssl.letsencrypt.domains contains duplicate host name %q", domain)
		}
		seen[host] = struct{}{}
		normalized = append(normalized, host)
	}
	return normalized, nil
}

func NormalizeLetsEncryptDomains(domains []string) ([]string, error) {
	return normalizeLetsEncryptDomains(domains)
}

func SaveSSLSettings(configPath string, settings SSLConfig) error {
	if err := ValidateSSLSettings(settings); err != nil {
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
	ssl := ensureYAMLMapValue(server, "ssl")
	setYAMLScalar(ssl, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	setYAMLScalar(ssl, "cert", settings.Cert, "!!str")
	setYAMLScalar(ssl, "key", settings.Key, "!!str")
	setYAMLScalar(ssl, "min_version", settings.MinVersion, "!!str")
	le := ensureYAMLMapValue(ssl, "letsencrypt")
	setYAMLScalar(le, "enabled", fmt.Sprint(settings.LetsEncrypt.Enabled), "!!bool")
	setYAMLScalar(le, "email", settings.LetsEncrypt.Email, "!!str")
	setYAMLScalar(le, "staging", fmt.Sprint(settings.LetsEncrypt.Staging), "!!bool")
	setYAMLScalar(le, "challenge", settings.LetsEncrypt.Challenge, "!!str")
	setYAMLScalar(le, "dns_provider", strings.ToLower(strings.TrimSpace(settings.LetsEncrypt.DNSProvider)), "!!str")
	domains, err := normalizeLetsEncryptDomains(settings.LetsEncrypt.Domains)
	if err != nil {
		return err
	}
	domainNodes := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, domain := range domains {
		domainNodes.Content = append(domainNodes.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: domain})
	}
	setYAMLNode(le, "domains", domainNodes)
	return saveYAMLConfig(configPath, &document)
}
