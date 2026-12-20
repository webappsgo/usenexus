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

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/net/publicsuffix"
)

var errPublicOriginUnavailable = errors.New("public origin is unavailable")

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
	if r == nil {
		if resolved, ok := a.BuildStartupURL(path); ok {
			return resolved
		}
		return path
	}
	return relativeURLWhenUnresolved(a.publicURL(r, path), path)
}

func (a *App) BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	if r == nil {
		return a.BuildStartupURL(path)
	}
	return validatedAbsoluteURL(a.publicURL(r, path))
}

func relativeURLWhenUnresolved(value, path string) string {
	if value == "" {
		return path
	}
	return value
}

func validatedAbsoluteURL(value string) (string, bool) {
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || parsed.User != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", false
	}
	return value, true
}

func (a *App) warnMissingPublicOrigin(r *http.Request, purpose string) {
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	a.reportMissingPublicOrigin(ctx, purpose)
}

func (a *App) reportMissingPublicOrigin(ctx context.Context, purpose string) {
	if a == nil {
		return
	}
	if a.Logger != nil {
		a.Logger.Warn("absolute URL unavailable because no public origin resolved", "purpose", purpose)
	}
	if a.Store == nil {
		return
	}
	admins, err := a.Store.AdminNotificationRecipients(ctx)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("list administrator recipients for public origin notice", "error", err)
		}
		return
	}
	link := "/server/" + a.configSnapshot().Server.AdminPath + "/url"
	for _, admin := range admins {
		if _, err := a.Store.CreateAdminNotification(ctx, admin.ID, store.NotificationInput{Type: "warning", Title: "Public server address required", Message: "Configure a validated public origin before using " + purpose + ".", Link: link}); err != nil {
			if a.Logger != nil {
				a.Logger.Error("create administrator public origin notice", "admin_id", admin.ID, "error", err)
			}
		}
	}
}

// BuildStartupURL resolves a configured URL without trusting request-only data.
func (a *App) BuildStartupURL(path string) (string, bool) {
	if origin := strings.TrimRight(strings.TrimSpace(a.configSnapshot().Server.PublicOrigin), "/"); origin != "" {
		resolved, ok := validatedAbsoluteURL(origin + resolvedURLPath(a.requestBaseURLPrefix(nil), path))
		if ok {
			return resolved, true
		}
	}
	return validatedAbsoluteURL(a.publicURL(nil, path))
}

func resolvedURLPath(base, path string) string {
	if path == "" {
		return base
	}
	return base + "/" + strings.TrimLeft(path, "/")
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

func (a *App) isOwnOrigin(r *http.Request, origin string) bool {
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Scheme == "" || parsedOrigin.Host == "" || parsedOrigin.User != nil || parsedOrigin.Path != "" || parsedOrigin.RawQuery != "" || parsedOrigin.Fragment != "" {
		return false
	}
	requested := normalizeOrigin(parsedOrigin)
	if configured := strings.TrimSpace(a.configSnapshot().Server.PublicOrigin); configured != "" {
		if parsed, parseErr := url.Parse(configured); parseErr == nil && requested == normalizeOrigin(parsed) {
			return true
		}
	}
	if (strings.EqualFold(parsedOrigin.Hostname(), a.torOnionAddress()) || strings.EqualFold(parsedOrigin.Hostname(), a.i2pAddress())) && parsedOrigin.Scheme == "http" && parsedOrigin.Port() == "" {
		return true
	}
	if !a.isListeningOrigin(parsedOrigin) {
		return false
	}
	if a.isOwnOriginHost(r, parsedOrigin.Hostname()) {
		return true
	}
	resolved, err := url.Parse(a.BuildURL(r, "/"))
	if err != nil || resolved.Host == "" || requested != normalizeOrigin(resolved) {
		return false
	}
	return a.isOwnOriginHost(r, resolved.Hostname())
}

func (a *App) isOwnOriginHost(r *http.Request, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if host == strings.TrimSuffix(strings.ToLower(a.torOnionAddress()), ".") || host == strings.TrimSuffix(strings.ToLower(a.i2pAddress()), ".") {
		return host != ""
	}
	configuredOrigin := strings.TrimSpace(a.configSnapshot().Server.PublicOrigin)
	if parsed, err := url.Parse(configuredOrigin); err == nil && parsed.Hostname() != "" && strings.EqualFold(parsed.Hostname(), host) {
		return true
	}
	domains := domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode)
	for _, learned := range a.learnedOriginHosts(requestContext(r)) {
		name, _ := requestHostValue(learned)
		if name != "" {
			domains = append(domains, name)
		}
	}
	if len(domains) > 0 && domainAllowed(host, domains) {
		return true
	}
	if len(domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode)) > 0 || configuredOrigin != "" {
		return false
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		return true
	}
	if machine, err := os.Hostname(); err == nil && strings.EqualFold(strings.TrimSuffix(machine, "."), host) {
		return true
	}
	return a.localInterfaceHasIP(host)
}

func (a *App) isListeningOrigin(origin *url.URL) bool {
	settings := a.configSnapshot().Server
	scheme := strings.ToLower(origin.Scheme)
	port := origin.Port()
	if scheme == "http" {
		if settings.SSL.Enabled && settings.HTTPSPort == 0 && settings.Port == 443 {
			return false
		}
		return port == "" && settings.Port == 80 || port == strconv.Itoa(settings.Port)
	}
	if scheme != "https" || !settings.SSL.Enabled && settings.HTTPSPort == 0 {
		return false
	}
	listeningPort := settings.HTTPSPort
	if listeningPort == 0 {
		listeningPort = settings.Port
	}
	return port == "" || port == strconv.Itoa(listeningPort) || listeningPort == 443 && port == "443"
}

func requestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background()
	}
	return r.Context()
}

func (a *App) localInterfaceHasIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var local net.IP
			switch value := address.(type) {
			case *net.IPNet:
				local = value.IP
			case *net.IPAddr:
				local = value.IP
			}
			if local != nil && local.Equal(ip) {
				return true
			}
		}
	}
	return false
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
	if r != nil {
		for _, learned := range a.learnedOriginHosts(r.Context()) {
			hostname, _ := requestHostValue(learned)
			if hostname != "" {
				domains = append(domains, hostname)
			}
		}
	}
	trustedProxy := r != nil && a.isTrustedPeer(r)
	host, port := "", ""
	if trustedProxy {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			candidate := firstHeaderValue(r.Header.Values(header))
			candidateHost, candidatePort := requestHostValue(candidate)
			if validPublicFQDNHostname(candidateHost, mode) && (a.isOwnOriginHost(r, candidateHost) || a.configSnapshot().Server.URLDetection.Learning && trustedProxyCanLearnDomain(candidateHost, domains)) {
				host, port = candidateHost, candidatePort
				break
			}
		}
	}
	if host == "" {
		candidateHost, candidatePort := requestHost(r)
		if validPublicFQDNHostname(candidateHost, mode) && a.isOwnOriginHost(r, candidateHost) {
			host, port = candidateHost, candidatePort
		}
	}
	if host == "" {
		for _, domain := range domains {
			if validPublicFQDNHostname(domain, mode) {
				host = domain
				break
			}
		}
		if host == "" {
			if machine, err := os.Hostname(); err == nil && validPublicFQDNHostname(machine, mode) {
				host = machine
			} else if machine := strings.TrimSpace(os.Getenv("HOSTNAME")); validPublicFQDNHostname(machine, mode) {
				host = machine
			} else {
				host = a.publicIPFallback()
			}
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
		if forwardedPort := trustedForwardedPort(r.Header); forwardedPort != "" {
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
	return scheme + "://" + host + resolvedURLPath(base, path)
}

func (a *App) requestFQDN(r *http.Request) string {
	value, ok := a.BuildAbsoluteURL(r, "/")
	if !ok {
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

func trustedForwardedPort(headers http.Header) string {
	for _, name := range []string{"X-Forwarded-Port", "X-Real-Port"} {
		if value := firstHeaderValue(headers.Values(name)); validPort(value) {
			return value
		}
	}
	return ""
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
	if strings.EqualFold(strings.TrimSpace(request.Header.Get("Front-End-Https")), "on") {
		return "https"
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
	if host == "" || net.ParseIP(host) != nil || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") || !config.IsValidHost(host, mode, "usenexus") {
		return false
	}
	return true
}

func validPublicFQDNHostname(value, mode string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	return validEnvironmentHostname(host, mode)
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
		domain, _ = requestHostValue(domain)
		domain = strings.ToLower(domain)
		if domain == "" {
			continue
		}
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
