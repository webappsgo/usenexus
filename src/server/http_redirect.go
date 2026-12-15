package server

import (
	"net"
	"net/http"
	"strings"
)

// HTTPRedirectHandler redirects ordinary HTTP requests to the configured HTTPS listener.
func (a *App) HTTPRedirectHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || loopbackPeer(r.RemoteAddr) || a.isTorRequest(r) || a.isI2PRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		host := a.httpsRedirectHost(r)
		if host == "" {
			http.Error(w, "HTTPS redirect is unavailable because the server FQDN is not configured.", http.StatusServiceUnavailable)
			return
		}
		target := *r.URL
		target.Scheme = "https"
		target.Host = host
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}

func (a *App) httpsRedirectHost(r *http.Request) string {
	settings := a.configSnapshot().Server
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(settings.FQDN), "."))
	if fqdn == "" {
		return ""
	}
	requestHost, _ := requestHostValue(r.Host)
	requestHost = strings.ToLower(strings.TrimSuffix(requestHost, "."))
	trusted := requestHost == fqdn
	for _, domain := range serverCertificateDomains(settings) {
		if requestHost == domain {
			trusted = true
			break
		}
	}
	if !trusted {
		requestHost = fqdn
	}
	return httpsRedirectHost(requestHost, settings.HTTPSPort)
}

func loopbackPeer(remoteAddress string) bool {
	peer := remoteAddress
	if host, _, err := net.SplitHostPort(remoteAddress); err == nil {
		peer = host
	}
	address := net.ParseIP(strings.Trim(peer, "[]"))
	return address != nil && address.IsLoopback()
}
