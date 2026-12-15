package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

type trackingMarkup struct{ tags, body string }

func trackingFor(cfg config.TrackingConfig) trackingMarkup {
	id, base := cfg.ID, strings.TrimSuffix(cfg.URL, "/")
	quoted := func(value string) string { b, _ := json.Marshal(value); return string(b) }
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(id, "G-") {
			return trackingMarkup{`<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(id) + `"></script>`, "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config'," + quoted(id) + ");"}
		}
		return trackingMarkup{`<script async src="https://www.google-analytics.com/analytics.js"></script>`, "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;ga('create'," + quoted(id) + ",'auto');ga('send','pageview');"}
	case "matomo", "piwik":
		return trackingMarkup{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + quoted(base+"/matomo.php") + "]);_paq.push(['setSiteId'," + quoted(id) + "]);var g=document.createElement('script');g.async=true;g.src=" + quoted(base+"/matomo.js") + ";document.head.appendChild(g);"}
	case "owa":
		return trackingMarkup{body: "var owa_baseUrl=" + quoted(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];owa_cmds.push(['setSiteId'," + quoted(id) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if base != "" {
			src = base + "/tracker.js"
		}
		return trackingMarkup{`<script src="` + html.EscapeString(src) + `" data-site="` + html.EscapeString(id) + `" defer></script>`, ""}
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if base != "" {
			src = base + "/js/script.js"
		}
		return trackingMarkup{`<script defer data-domain="` + html.EscapeString(id) + `" src="` + html.EscapeString(src) + `"></script>`, ""}
	case "umami":
		return trackingMarkup{`<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + html.EscapeString(id) + `"></script>`, ""}
	case "simple":
		return trackingMarkup{`<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`, ""}
	case "cloudflare":
		return trackingMarkup{`<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + html.EscapeString(id) + `"}'></script>`, ""}
	}
	return trackingMarkup{}
}

func (a *App) trackingAllowed(r *http.Request) bool {
	return r != nil && !a.isTorRequest(r) && !a.isI2PRequest(r) && readCookieConsent(r).Analytics && trackingFor(a.configSnapshot().Server.Tracking).tags != "" || r != nil && !a.isTorRequest(r) && !a.isI2PRequest(r) && readCookieConsent(r).Analytics && trackingFor(a.configSnapshot().Server.Tracking).body != ""
}

func (a *App) trackingScriptMarkup(r *http.Request) template.HTML {
	if !a.trackingAllowed(r) {
		return ""
	}
	t := trackingFor(a.configSnapshot().Server.Tracking)
	out := t.tags
	if t.body != "" {
		out += `<script async src="/server/tracking.js"></script>`
	}
	return template.HTML(out)
}

func (a *App) trackingNoscriptMarkup(r *http.Request) template.HTML {
	if !a.trackingAllowed(r) || a.configSnapshot().Server.Tracking.Type != "simple" {
		return ""
	}
	return template.HTML(`<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`)
}

func (a *App) trackingScriptHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.isTorRequest(r) || a.isI2PRequest(r) || !readCookieConsent(r).Analytics {
		http.NotFound(w, r)
		return
	}
	body := trackingFor(a.configSnapshot().Server.Tracking).body
	if body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(body))
	}
}

func trackingCSPHosts(cfg config.TrackingConfig) (script, connect, image string) {
	if cfg.Type == "" {
		return
	}
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err == nil {
			host := u.Scheme + "://" + u.Host
			script, connect = host, host
		}
	}
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			script = "https://www.googletagmanager.com"
			connect = "https://www.google-analytics.com"
		} else {
			script = "https://www.google-analytics.com"
			connect = "https://www.google-analytics.com"
		}
	case "fathom":
		if script == "" {
			script = "https://cdn.usefathom.com"
			connect = "https://cdn.usefathom.com"
		}
	case "plausible":
		if script == "" {
			script = "https://plausible.io"
			connect = "https://plausible.io"
		}
	case "simple":
		script = "https://scripts.simpleanalyticscdn.com"
		connect = "https://queue.simpleanalyticscdn.com"
		image = "https://queue.simpleanalyticscdn.com"
	case "cloudflare":
		script = "https://static.cloudflareinsights.com"
		connect = "https://cloudflareinsights.com"
	}
	return
}

func trackingTest(ctx context.Context, cfg config.TrackingConfig) error {
	if err := config.ValidateTracking(&cfg); err != nil {
		return err
	}
	if cfg.URL == "" {
		return fmt.Errorf("this provider does not use a testable URL")
	}
	parsed, _ := url.Parse(cfg.URL)
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("analytics host could not be resolved")
	}
	public := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		ip := address.IP
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("analytics host resolves to a non-public address")
		}
		public = append(public, ip)
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	transport := &http.Transport{DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil || !strings.EqualFold(host, parsed.Hostname()) {
			return nil, fmt.Errorf("unexpected analytics destination")
		}
		var lastErr error
		for _, ip := range public {
			conn, dialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, cfg.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return fmt.Errorf("close analytics response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("analytics endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}
