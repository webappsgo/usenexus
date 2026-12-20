package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var devOnlyHostSuffixes = map[string]struct{}{
	"localhost": {}, "test": {}, "example": {}, "invalid": {}, "local": {}, "lan": {},
	"internal": {}, "home": {}, "localdomain": {}, "home.arpa": {}, "intranet": {}, "corp": {}, "private": {},
}

func DefaultURLDetectionConfig() URLDetectionConfig {
	return URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true}
}

func ValidateURLDetectionSettings(settings URLDetectionConfig) error {
	if settings.MinSamples < 1 || settings.MinSamples > 10000 {
		return errors.New("server.url_detection.min_samples must be between 1 and 10000")
	}
	duration, err := parseConfigDuration(settings.SampleWindow)
	if err != nil || duration <= 0 {
		return errors.New("server.url_detection.sample_window must be a positive duration")
	}
	return nil
}

func ValidatePublicOrigin(value string) error {
	return ValidatePublicOriginForMode(value, "production", "usenexus")
}

// ValidatePublicOriginForMode validates an absolute public origin for the configured host rules.
func ValidatePublicOriginForMode(value, mode, projectName string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	origin, err := url.Parse(value)
	if err != nil || origin == nil || origin.Opaque != "" || origin.User != nil || origin.Host == "" || strings.HasSuffix(origin.Host, ":") || strings.Contains(value, "#") || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return errors.New("server.public_origin must be an absolute origin without a path, query, fragment, or userinfo")
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	if host == "" {
		return errors.New("server.public_origin must contain a valid host")
	}
	if port := origin.Port(); port != "" {
		parsedPort, parseErr := strconv.Atoi(port)
		if parseErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return errors.New("server.public_origin contains an invalid port")
		}
	}
	address, addressErr := netip.ParseAddr(host)
	isIP := addressErr == nil
	overlay := strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit")
	httpAllowed := overlay || isPrivateHostname(host)
	if isIP {
		allowed, local := publicOriginIPPolicy(address, localInterfaceAddress(address))
		if !allowed {
			return errors.New("server.public_origin IP address must be loopback, private, or assigned to this node")
		}
		httpAllowed = local
	} else if !IsValidHost(host, mode, projectName) {
		return errors.New("server.public_origin host must be valid for the configured server mode")
	}
	switch strings.ToLower(origin.Scheme) {
	case "https":
	case "http":
		if !httpAllowed {
			return errors.New("server.public_origin requires HTTPS for public hosts")
		}
	default:
		return errors.New("server.public_origin scheme must be HTTPS, or HTTP for a local or overlay host")
	}
	return nil
}

func publicOriginIPPolicy(address netip.Addr, nodeOwned bool) (allowed, httpAllowed bool) {
	httpAllowed = address.IsPrivate() || address.IsLoopback()
	return httpAllowed || nodeOwned, httpAllowed
}

// IsValidHost validates a host name using the production or development rules.
func IsValidHost(host, mode, projectName string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil || len(host) > 253 || !keyserverHostPattern.MatchString(host) {
		return false
	}
	development := mode == "development" || mode == "debug"
	if host == "localhost" {
		return development
	}
	if development && projectName != "" && host == strings.ToLower(projectName) {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return true
	}
	if development && projectName != "" && strings.HasSuffix(host, "."+strings.ToLower(projectName)) {
		return true
	}
	for suffix := range devOnlyHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return development
		}
	}
	publicSuffix, icann := publicsuffix.PublicSuffix(host)
	if !development && !icann {
		return false
	}
	etldPlusOne, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil && etldPlusOne != "" && publicSuffix != ""
}

// IsValidSSLHost accepts only public DNS names that can receive public certificates.
func IsValidSSLHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return false
	}
	return IsValidHost(host, "production", "")
}

func isPrivateHostname(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return true
	}
	for suffix := range devOnlyHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func localInterfaceAddress(address netip.Addr) bool {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, item := range interfaces {
		prefix, err := netip.ParsePrefix(item.String())
		if err == nil && prefix.Addr().Unmap() == address.Unmap() {
			return true
		}
	}
	return false
}

func SaveURLSettings(configPath string, detection URLDetectionConfig, publicOrigin string) error {
	return SaveURLSettingsForMode(configPath, detection, publicOrigin, "production")
}

// SaveURLSettingsForMode persists URL settings after validating the origin for the active mode.
func SaveURLSettingsForMode(configPath string, detection URLDetectionConfig, publicOrigin, mode string) error {
	if err := ValidateURLDetectionSettings(detection); err != nil {
		return err
	}
	publicOrigin = strings.TrimSpace(publicOrigin)
	if err := ValidatePublicOriginForMode(publicOrigin, mode, "usenexus"); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "web.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	urlDetection := ensureYAMLMapValue(server, "url_detection")
	setYAMLScalar(urlDetection, "learning", strconv.FormatBool(detection.Learning), "!!bool")
	setYAMLScalar(urlDetection, "min_samples", strconv.Itoa(detection.MinSamples), "!!int")
	setYAMLScalar(urlDetection, "sample_window", detection.SampleWindow, "!!str")
	setYAMLScalar(urlDetection, "log_changes", strconv.FormatBool(detection.LogChanges), "!!bool")
	setYAMLScalar(urlDetection, "live_reload", strconv.FormatBool(detection.LiveReload), "!!bool")
	setYAMLScalar(server, "public_origin", publicOrigin, "!!str")
	if err := saveAreaDocument(configPath, "web.yml", document); err != nil {
		return fmt.Errorf("save URL detection settings: %w", err)
	}
	return nil
}
