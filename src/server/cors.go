package server

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const corsAllowedHeaders = "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name"

type corsOrigins struct {
	allowed  map[string]struct{}
	explicit map[string]struct{}
	wildcard bool
	disabled bool
}

type originSample struct {
	count     int
	firstSeen time.Time
	reached   bool
}

func (a *App) resolvedCORSOrigins(r *http.Request) corsOrigins {
	result := corsOrigins{allowed: make(map[string]struct{}), explicit: make(map[string]struct{})}
	configuration := strings.TrimSpace(a.configSnapshot().Web.CORS)
	if configuration == "" {
		result.disabled = true
		return result
	}
	if configuration != "*" {
		for _, value := range strings.Split(configuration, ",") {
			origin := parseCORSOrigin(value)
			if origin == "" {
				continue
			}
			result.allowed[origin] = struct{}{}
			result.explicit[origin] = struct{}{}
		}
	}
	for _, domain := range domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode) {
		result.allowed["https://"+strings.ToLower(domain)] = struct{}{}
	}
	if learned := a.trustedProxyLearnedOrigin(r); learned != "" {
		result.allowed[learned] = struct{}{}
	}
	for _, host := range a.learnedOriginHosts(r.Context()) {
		result.allowed["https://"+host] = struct{}{}
	}
	if len(result.allowed) == 0 {
		result.wildcard = true
	}
	return result
}

func parseCORSOrigin(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	return normalizeOrigin(parsed)
}

func (a *App) trustedProxyLearnedOrigin(r *http.Request) string {
	host := a.trustedProxyLearnedHost(r)
	if host == "" {
		return ""
	}
	serverSettings := a.configSnapshot().Server
	domains := domainListForMode(os.Getenv("DOMAIN"), serverSettings.Mode)
	hostname, _ := requestHostValue(host)
	learnable := serverSettings.URLDetection.Learning && (len(domains) == 0 || len(domains) == 1 && trustedProxyCanLearnDomain(hostname, domains))
	if !domainAllowed(hostname, domains) && !learnable {
		return ""
	}
	if a.Store != nil && learnable {
		scheme := forwardedScheme(r)
		known := false
		for _, learned := range a.learnedOriginHosts(r.Context()) {
			if learned == host {
				known = true
				break
			}
		}
		explicitlyAllowed := len(domains) > 0 && domainAllowed(hostname, domains)
		if known || explicitlyAllowed || learnable && a.recordTrustedOriginSample(host, time.Now()) {
			if err := a.Store.LearnTrustedOriginWithScheme(r.Context(), host, scheme, time.Now()); err != nil {
				return forwardedScheme(r) + "://" + host
			}
			a.learnedOriginsMu.Lock()
			a.learnedOriginsAt = time.Time{}
			a.learnedOriginsMu.Unlock()
			if serverSettings.URLDetection.LogChanges && !known && a.Logger != nil {
				a.Logger.Info("trusted proxy domain learned", "host", host)
			}
		}
	}
	return forwardedScheme(r) + "://" + host
}

func (a *App) recordTrustedOriginSample(host string, now time.Time) bool {
	settings := a.configSnapshot().Server.URLDetection
	window, err := time.ParseDuration(settings.SampleWindow)
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}
	a.originSamplesMu.Lock()
	defer a.originSamplesMu.Unlock()
	if a.originSamples == nil {
		a.originSamples = make(map[string]originSample)
	}
	for candidate, sample := range a.originSamples {
		if now.Sub(sample.firstSeen) > window {
			delete(a.originSamples, candidate)
		}
	}
	sample := a.originSamples[host]
	if sample.firstSeen.IsZero() || now.Sub(sample.firstSeen) > window {
		sample = originSample{firstSeen: now}
	}
	if sample.count < settings.MinSamples {
		sample.count++
	}
	if sample.count >= settings.MinSamples {
		sample.reached = true
	}
	if len(a.originSamples) >= 1000 {
		oldestHost := ""
		var oldest time.Time
		for candidate, value := range a.originSamples {
			if oldestHost == "" || value.firstSeen.Before(oldest) {
				oldestHost, oldest = candidate, value.firstSeen
			}
		}
		if oldestHost != "" && oldestHost != host {
			delete(a.originSamples, oldestHost)
		}
	}
	a.originSamples[host] = sample
	return sample.reached
}

func (a *App) resetTrustedOriginSamples() {
	a.originSamplesMu.Lock()
	a.originSamples = nil
	a.originSamplesMu.Unlock()
}

func (a *App) trustedProxyLearnedHost(r *http.Request) string {
	if r == nil || !a.isTrustedPeer(r) {
		return ""
	}
	var host, port string
	for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		candidateHost, candidatePort := requestHostValue(firstHeaderValue(r.Header.Values(header)))
		if validEnvironmentHostname(candidateHost, a.configSnapshot().Server.Mode) {
			host, port = candidateHost, candidatePort
			break
		}
	}
	if host == "" {
		return ""
	}
	if forwardedPort := trustedForwardedPort(r.Header); forwardedPort != "" {
		port = forwardedPort
	}
	scheme := forwardedScheme(r)
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return host
}

func (a *App) learnedOriginHosts(ctx context.Context) []string {
	a.learnedOriginsMu.RLock()
	if time.Since(a.learnedOriginsAt) < time.Minute {
		hosts := append([]string(nil), a.learnedOrigins...)
		a.learnedOriginsMu.RUnlock()
		return hosts
	}
	a.learnedOriginsMu.RUnlock()
	if a.Store == nil {
		return nil
	}
	hosts, err := a.Store.LearnedOrigins(ctx, time.Now())
	if err != nil {
		return nil
	}
	a.learnedOriginsMu.Lock()
	a.learnedOrigins = append([]string(nil), hosts...)
	a.learnedOriginsAt = time.Now()
	a.learnedOriginsMu.Unlock()
	return hosts
}

func (a *App) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := a.resolvedCORSOrigins(r)
		origin := r.Header.Get("Origin")
		allowed := false
		if !origins.disabled && origin != "" {
			canonical := parseCORSOrigin(origin)
			_, allowed = origins.allowed[canonical]
			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				if _, explicit := origins.explicit[canonical]; explicit {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			} else if origins.wildcard {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
			w.Header().Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions && origin != "" {
			if !origins.disabled {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", corsAllowedHeaders)
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
