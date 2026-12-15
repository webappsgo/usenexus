package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

func (a *App) schemeWithoutRequest(ctx context.Context) string {
	if origin := strings.TrimSpace(a.configSnapshot().Server.PublicOrigin); origin != "" {
		if parsed, err := url.Parse(origin); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
			return parsed.Scheme
		}
	}
	settings := a.configSnapshot().Server
	if settings.SSL.Enabled || settings.Port == 443 || settings.HTTPSPort > 0 {
		return "https"
	}
	if a.Store != nil {
		if scheme, err := a.Store.LatestLearnedOriginScheme(ctx, time.Now()); err == nil && scheme != "" {
			return scheme
		}
	}
	return "http"
}

func (a *App) BuildURL(r *http.Request, path string) string {
	return a.publicURL(r, path)
}

// BuildStartupURL resolves a configured URL without trusting request-only data.
func (a *App) BuildStartupURL(path string) (string, bool) {
	value := a.publicURL(nil, path)
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return "", false
	}
	return value, true
}

// OutboundArchiveOrigin uses the configured origin or a validated startup URL.
func (a *App) OutboundArchiveOrigin() string {
	if origin := strings.TrimRight(strings.TrimSpace(a.configSnapshot().Server.PublicOrigin), "/"); origin != "" {
		return origin
	}
	root, ok := a.BuildStartupURL("/")
	if !ok {
		return ""
	}
	return strings.TrimRight(root, "/")
}

func (a *App) publicURL(r *http.Request, path string) string {
	if a.isTorRequest(r) {
		base := a.requestBaseURLPrefix(r)
		return "http://" + a.torOnionAddress() + base + "/" + strings.TrimLeft(path, "/")
	}
	if a.isI2PRequest(r) {
		base := a.requestBaseURLPrefix(r)
		return "http://" + a.i2pAddress() + base + "/" + strings.TrimLeft(path, "/")
	}
	mode := a.configSnapshot().Server.Mode
	domains := domainListForMode(os.Getenv("DOMAIN"), mode)
	trustedProxy := r != nil && a.isTrustedPeer(r)
	host, port := "", ""
	if trustedProxy {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			candidate := firstHeaderValue(r.Header.Values(header))
			candidateHost, candidatePort := requestHostValue(candidate)
			if validEnvironmentHostname(candidateHost, mode) && (domainAllowed(candidateHost, domains) || a.configSnapshot().Server.URLDetection.Learning && trustedProxyCanLearnDomain(candidateHost, domains)) {
				host, port = candidateHost, candidatePort
				break
			}
		}
	}
	if host == "" {
		candidateHost, candidatePort := requestHost(r)
		if validEnvironmentHostname(candidateHost, mode) && domainAllowed(candidateHost, domains) {
			host, port = candidateHost, candidatePort
		}
	}
	if host == "" {
		if len(domains) > 0 {
			host = domains[0]
		} else if machine, err := os.Hostname(); err == nil && validEnvironmentHostname(machine, mode) {
			host = machine
		} else if machine := strings.TrimSpace(os.Getenv("HOSTNAME")); validEnvironmentHostname(machine, mode) {
			host = machine
		} else {
			host = firstGlobalAddress()
		}
		port = ""
	}
	if host == "" {
		return ""
	}
	scheme := "http"
	if r == nil {
		scheme = a.schemeWithoutRequest(context.Background())
	} else if trustedProxy {
		scheme = forwardedScheme(r)
	} else if r.TLS != nil {
		scheme = "https"
	}
	base := a.requestBaseURLPrefix(r)
	if trustedProxy {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if prefix, valid := safeForwardedPrefix(firstHeaderValue(r.Header.Values(header))); valid {
				base = strings.TrimRight(prefix, "/")
				break
			}
		}
		if forwardedPort := firstHeaderValue(r.Header.Values("X-Forwarded-Port")); validPort(forwardedPort) {
			port = forwardedPort
		}
	}
	if port == "" {
		if scheme == "https" && a.configSnapshot().Server.HTTPSPort > 0 {
			port = strconv.Itoa(a.configSnapshot().Server.HTTPSPort)
		} else if a.configSnapshot().Server.Port > 0 {
			port = strconv.Itoa(a.configSnapshot().Server.Port)
		}
	}
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if hostIP := net.ParseIP(host); hostIP != nil && hostIP.To4() == nil {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + base + "/" + strings.TrimLeft(path, "/")
}

func (a *App) requestFQDN(r *http.Request) string {
	value := a.publicURL(r, "/")
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func requestHost(r *http.Request) (string, string) {
	if r == nil {
		return "", ""
	}
	return requestHostValue(r.Host)
}

func requestHostValue(value string) (string, string) {
	host := strings.TrimSpace(value)
	if name, port, err := net.SplitHostPort(host); err == nil {
		if validPort(port) {
			return strings.Trim(name, "[]"), port
		}
		return "", ""
	}
	return strings.Trim(host, "[]"), ""
}

func firstHeaderValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.Split(values[0], ",")[0])
}

func validPort(value string) bool {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	return err == nil && port > 0 && port <= 65535
}

func forwardedScheme(request *http.Request) string {
	value := strings.ToLower(firstHeaderValue(request.Header.Values("X-Forwarded-Proto")))
	if value == "http" || value == "https" {
		return value
	}
	if strings.EqualFold(strings.TrimSpace(request.Header.Get("X-Forwarded-Ssl")), "on") {
		return "https"
	}
	if value := strings.ToLower(firstHeaderValue(request.Header.Values("X-Url-Scheme"))); value == "http" || value == "https" {
		return value
	}
	if request.TLS != nil {
		return "https"
	}
	return "http"
}

func safeForwardedPrefix(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value[0] != '/' || strings.ContainsAny(value, "?#\\\r\n\x00") {
		return "", false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return "", false
		}
	}
	return value, true
}

func domainListForMode(value, mode string) []string {
	domains, _, _ := normalizeDomainEntries(value, mode)
	return domains
}

func normalizeDomainEntries(value, mode string) (domains, normalized, invalid []string) {
	seen := make(map[string]struct{})
	for _, entry := range strings.Split(value, ",") {
		host, changed, err := NormalizeDomainEntry(entry, mode)
		if err != nil {
			if strings.TrimSpace(entry) != "" {
				invalid = append(invalid, strings.TrimSpace(entry))
			}
			continue
		}
		if changed {
			normalized = append(normalized, entry+"="+host)
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		domains = append(domains, host)
	}
	return domains, normalized, invalid
}

// NormalizeDomainEntry removes URL decorations and validates one DOMAIN entry.
func NormalizeDomainEntry(value, mode string) (string, bool, error) {
	original := strings.TrimSpace(value)
	if original == "" {
		return "", false, errors.New("domain entry is empty")
	}
	entry := original
	if strings.Contains(entry, "://") {
		parsed, err := url.Parse(entry)
		if err != nil || parsed == nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Host == "" {
			return "", false, errors.New("domain entry has an invalid scheme or authority")
		}
		if port := parsed.Port(); port != "" && !validPort(port) {
			return "", false, errors.New("domain entry has an invalid port")
		}
		entry = parsed.Hostname()
	} else {
		if separator := strings.IndexAny(entry, "/?#"); separator >= 0 {
			entry = entry[:separator]
		}
		if strings.Contains(entry, "@") {
			return "", false, errors.New("domain entry contains userinfo")
		}
		if strings.HasPrefix(entry, "[") {
			host, _, err := net.SplitHostPort(entry)
			if err != nil {
				return "", false, errors.New("domain entry has an invalid host or port")
			}
			entry = host
		} else if strings.Count(entry, ":") == 1 {
			parts := strings.SplitN(entry, ":", 2)
			if !validPort(parts[1]) {
				return "", false, errors.New("domain entry has an invalid port")
			}
			entry = parts[0]
		} else if strings.Contains(entry, ":") {
			return "", false, errors.New("domain entry is not a hostname")
		}
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
	if !validEnvironmentHostname(host, mode) {
		return "", false, errors.New("domain entry is not a valid public hostname")
	}
	return host, host != value, nil
}

func validEnvironmentHostname(value, mode string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if host == "" || net.ParseIP(host) != nil || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") || !validPublicHost(host) {
		return false
	}
	if !strings.Contains(host, ".") {
		return host == "usenexus" && (mode == "development" || mode == "debug")
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func domainAllowed(host string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, domain := range domains {
		if host == domain {
			return true
		}
	}
	base := domainWildcardBase(domains)
	if base == "" || net.ParseIP(host) != nil {
		return false
	}
	hostBase, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil && hostBase == base && host != base && strings.HasSuffix(host, "."+base)
}

func trustedProxyCanLearnDomain(host string, domains []string) bool {
	if len(domains) != 1 || net.ParseIP(host) != nil {
		return false
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(domains[0])
	if err != nil {
		return false
	}
	hostBase, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil && hostBase == base && host != base && strings.HasSuffix(host, "."+base)
}

func domainWildcardBase(domains []string) string {
	baseCounts := make(map[string]map[string]struct{})
	for _, domain := range domains {
		if net.ParseIP(domain) != nil {
			continue
		}
		base, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			continue
		}
		if baseCounts[base] == nil {
			baseCounts[base] = make(map[string]struct{})
		}
		baseCounts[base][domain] = struct{}{}
	}
	if len(baseCounts) != 1 {
		return ""
	}
	for base, hosts := range baseCounts {
		if len(hosts) >= 2 {
			return base
		}
	}
	return ""
}

func validPublicHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " /\\\t\r\n") || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		_, sharedRange, _ := net.ParseCIDR("100.64.0.0/10")
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !sharedRange.Contains(ip)
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func firstGlobalAddress() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var host string
			switch value := address.(type) {
			case *net.IPNet:
				host = value.IP.String()
			case *net.IPAddr:
				host = value.IP.String()
			}
			if validPublicHost(host) {
				return host
			}
		}
	}
	return ""
}
