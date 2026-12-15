package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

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
	private := overlay || host == "localhost" || strings.HasSuffix(host, ".localhost")
	if isIP {
		private = address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || localInterfaceAddress(address)
	} else if !keyserverHostPattern.MatchString(host) {
		return errors.New("server.public_origin host must be a valid hostname or an allowed IP address")
	}
	switch strings.ToLower(origin.Scheme) {
	case "https":
	case "http":
		if !private {
			return errors.New("server.public_origin requires HTTPS for public hosts")
		}
	default:
		return errors.New("server.public_origin scheme must be HTTPS, or HTTP for a local or overlay host")
	}
	return nil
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
	if err := ValidateURLDetectionSettings(detection); err != nil {
		return err
	}
	publicOrigin = strings.TrimSpace(publicOrigin)
	if err := ValidatePublicOrigin(publicOrigin); err != nil {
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
