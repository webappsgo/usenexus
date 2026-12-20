package server

import (
	"net"
	"net/http"
	"net/url"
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
			http.Error(w, "HTTPS redirect is unavailable because no public host could be resolved.", http.StatusServiceUnavailable)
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
	requestURL, ok := a.BuildAbsoluteURL(r, "")
	if !ok {
		return ""
	}
	parsed, err := url.Parse(requestURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	return httpsRedirectHost(parsed.Hostname(), settings.HTTPSPort)
}

func loopbackPeer(remoteAddress string) bool {
	peer := remoteAddress
	if host, _, err := net.SplitHostPort(remoteAddress); err == nil {
		peer = host
	}
	address := net.ParseIP(strings.Trim(peer, "[]"))
	return address != nil && address.IsLoopback()
}
