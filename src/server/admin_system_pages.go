package server

import (
	"bytes"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

type adminNetworkPageData struct {
	Address, HTTPSPort, NNTPAddress, NNTPTLS, SMTPAddress               string
	AdminPath, CSRF, BindAddress, BindPort, TrustedProxies, ProxyHeader string
	Status, Error                                                       string
	Checks                                                              []healthCheckRow
}

type adminMaintenancePageData struct {
	Status, Mode, Incident, RecoveryPolicy string
	StatusCSS                              string
	AdminPath                              string
	Checks                                 []healthCheckRow
}

var adminNetworkPageTemplate = template.Must(template.New("admin-network-page").Parse(`<section class="section-card" aria-labelledby="network-listeners-heading">
  <h2 id="network-listeners-heading">Listener configuration</h2>
  <p>These values describe the configured listener addresses and ports. Change listener configuration in the server configuration and restart the service when required.</p>
  <dl class="info-list">
    <dt>HTTP address</dt><dd><code class="long-string">{{.Address}}</code></dd>
    {{if .HTTPSPort}}<dt>HTTPS port</dt><dd><code>{{.HTTPSPort}}</code></dd>{{end}}
    <dt>NNTP address</dt><dd><code class="long-string">{{.NNTPAddress}}</code></dd>
    <dt>NNTP over TLS port</dt><dd><code>{{.NNTPTLS}}</code></dd>
    <dt>SMTP listeners</dt><dd><code class="long-string">{{.SMTPAddress}}</code></dd>
  </dl>
</section>
<section class="section-card" aria-labelledby="network-settings-heading">
  <h2 id="network-settings-heading">Network settings</h2>
  {{if .Status}}<p class="alert alert-info" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
  <p>Address and port changes take effect after the server restarts. Trusted proxy changes apply when the configuration reloads.</p>
  <form method="post" action="/server/{{.AdminPath}}/network">
    <input type="hidden" name="csrf_token" value="{{.CSRF}}">
    <label for="server-address">HTTP bind address</label><input id="server-address" name="address" value="{{.BindAddress}}" required autocomplete="off">
    <label for="server-port">HTTP port</label><input id="server-port" name="port" type="number" min="1" max="65535" value="{{.BindPort}}" required inputmode="numeric">
    <label for="trusted-proxies">Trusted proxies</label><textarea id="trusted-proxies" name="proxy.trusted" rows="5" aria-describedby="trusted-proxies-help">{{.TrustedProxies}}</textarea><p id="trusted-proxies-help">Enter one IP address or CIDR range per line.</p>
    <label for="proxy-ip-header">Client IP header</label><input id="proxy-ip-header" name="proxy.ip_header" value="{{.ProxyHeader}}" required aria-describedby="proxy-ip-header-help"><p id="proxy-ip-header-help">Use auto to detect a supported proxy header, or pin one header name.</p>
    <button class="btn btn-primary" type="submit">Save network settings</button>
  </form>
</section>
<section class="section-card" aria-labelledby="network-health-heading">
  <h2 id="network-health-heading">Network-related health checks</h2>
  {{if .Checks}}<div class="table-wrapper"><table class="data-table"><caption class="visually-hidden">Current health checks</caption><thead><tr><th scope="col">Check</th><th scope="col">Status</th></tr></thead><tbody>{{range .Checks}}<tr><th scope="row">{{.Key}}</th><td>{{.Status}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No network health checks are currently registered.</p>{{end}}
</section>
<section class="section-card" aria-labelledby="network-controls-heading">
  <h2 id="network-controls-heading">Network controls</h2>
  <ul><li><a href="/server/{{.AdminPath}}/network/tor">Tor hidden service</a></li><li><a href="/server/{{.AdminPath}}/network/i2p">I2P service</a></li><li><a href="/server/{{.AdminPath}}/network/geoip">GeoIP access controls</a></li><li><a href="/server/{{.AdminPath}}/network/blocklists">IP and domain blocklists</a></li><li><a href="/server/{{.AdminPath}}/security/allowlist">Trusted IP allowlist</a></li></ul>
</section>`))

var adminMaintenancePageTemplate = template.Must(template.New("admin-maintenance-page").Parse(`<section class="section-card" aria-labelledby="maintenance-state-heading">
  <h2 id="maintenance-state-heading">Service state</h2>
  <p class="status-banner status-{{.StatusCSS}}" role="status">{{.Status}}</p>
  <p>The maintenance state is automatic. This page is read-only; it cannot force the service into or out of maintenance mode.</p>
  <dl class="info-list"><dt>Configured server mode</dt><dd>{{.Mode}}</dd><dt>Maintenance incident</dt><dd>{{.Incident}}</dd><dt>Self-healing policy</dt><dd>{{.RecoveryPolicy}}</dd></dl>
</section>
<section class="section-card" aria-labelledby="maintenance-checks-heading">
  <h2 id="maintenance-checks-heading">Component checks</h2>
  {{if .Checks}}<div class="table-wrapper"><table class="data-table"><caption class="visually-hidden">Current component health checks</caption><thead><tr><th scope="col">Component</th><th scope="col">Status</th></tr></thead><tbody>{{range .Checks}}<tr><th scope="row">{{.Key}}</th><td>{{.Status}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No component checks are currently available.</p>{{end}}
</section>
<section class="section-card" aria-labelledby="maintenance-recovery-heading">
  <h2 id="maintenance-recovery-heading">Recovery guidance</h2>
  <p>Resolve the reported database or required-file problem first. Review the component checks and server logs, then use the local <code>usenexus --maintenance</code> commands or restart the service when operator action is required. This page does not expose configuration values, host paths, secrets, or log contents.</p>
  <p><a href="/server/healthz">View the public health summary</a> · <a href="/server/{{.AdminPath}}/logs">Review server logs</a> · <a href="/server/{{.AdminPath}}/info">Server information</a></p>
</section>`))

func (a *App) adminNetworkPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 16384); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
		settings := config.ServerNetworkSettings{
			Address: strings.TrimSpace(r.FormValue("address")), Port: port,
			TrustedProxies: splitAdminLines(r.FormValue("proxy.trusted")), ClientIPHeader: strings.TrimSpace(r.FormValue("proxy.ip_header")),
		}
		if err == nil {
			err = config.ValidateServerNetworkSettings(settings)
		}
		if err == nil && a.configSnapshot().Server.HTTPSPort == settings.Port {
			err = errors.New("HTTP port cannot match the configured HTTPS port")
		}
		if err != nil {
			a.renderNetworkPage(w, r, "", "Network settings are invalid. Enter a bind address, a port from 1 to 65535, and valid trusted proxy entries.", &settings, http.StatusUnprocessableEntity)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			a.renderNetworkPage(w, r, "", "Network settings cannot be saved because the server configuration file is unavailable.", &settings, http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveServerNetworkSettings(a.ConfigPath, settings); err != nil {
			a.internalError(w, r, err)
			return
		}
		result, err := a.reloadConfiguration(r.Context(), a.ConfigPath)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		message := "Network settings saved."
		if result.PendingRestart {
			message = "Trusted proxy settings were applied. The address and port changes require a server restart."
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network?status="+url.QueryEscape(message), http.StatusSeeOther)
		return
	}
	status := ""
	if r.URL.Query().Get("status") == "Network settings saved." || r.URL.Query().Get("status") == "Trusted proxy settings were applied. The address and port changes require a server restart." {
		status = r.URL.Query().Get("status")
	}
	a.renderNetworkPage(w, r, status, "", nil, http.StatusOK)
}

func (a *App) renderNetworkPage(w http.ResponseWriter, r *http.Request, status, pageError string, submitted *config.ServerNetworkSettings, statusCode int) {
	cfg := a.configSnapshot()
	health := a.buildHealthResponse()
	if pending, reasons := a.pendingRestartState(); pending && status == "" {
		status = "A server restart is required to apply: " + strings.Join(reasons, ", ") + "."
	}
	settings := config.ServerNetworkSettings{Address: cfg.Server.Address, Port: cfg.Server.Port, TrustedProxies: cfg.Server.TrustedProxies.Additional, ClientIPHeader: cfg.Server.TrustedProxies.ClientIPHeader}
	if strings.TrimSpace(a.ConfigPath) != "" {
		if saved, err := config.Load(a.ConfigPath); err == nil {
			settings = config.ServerNetworkSettings{Address: saved.Server.Address, Port: saved.Server.Port, TrustedProxies: saved.Server.TrustedProxies.Additional, ClientIPHeader: saved.Server.TrustedProxies.ClientIPHeader}
		}
	}
	if submitted != nil {
		settings = *submitted
	}
	data := adminNetworkPageData{
		Address:     netAddress(cfg.Server.Address, cfg.Server.Port),
		HTTPSPort:   configPort(cfg.Server.HTTPSPort),
		NNTPAddress: netAddress(cfg.NNTP.Address, cfg.NNTP.Port), NNTPTLS: configPort(cfg.NNTP.TLSPort),
		SMTPAddress: smtpListenerSummary(cfg), AdminPath: cfg.Server.AdminPath,
		BindAddress: settings.Address, BindPort: strconv.Itoa(settings.Port), TrustedProxies: strings.Join(settings.TrustedProxies, "\n"), ProxyHeader: settings.ClientIPHeader,
		Status: status, Error: pageError,
	}
	if csrf, err := r.Cookie(csrfCookieName); err == nil {
		data.CSRF = csrf.Value
	}
	for _, check := range health.Checks.order {
		if strings.Contains(check, "network") || check == "tor" || check == "i2p" || check == "geoip" {
			data.Checks = append(data.Checks, healthCheckRow{Key: check, Status: health.Checks.values[check]})
		}
	}
	var body bytes.Buffer
	if err := adminNetworkPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Network", Body: template.HTML(body.String())}, statusCode)
}

func smtpListenerSummary(cfg config.Config) string {
	addresses := make([]string, 0, 3)
	if cfg.SMTPIn.Enabled && cfg.SMTPIn.Port > 0 {
		addresses = append(addresses, netAddress(cfg.SMTPIn.Address, cfg.SMTPIn.Port)+" (MX)")
	}
	if cfg.SMTPSubmission.Enabled && cfg.SMTPSubmission.Port > 0 && cfg.Server.SSL.Enabled {
		addresses = append(addresses, netAddress(cfg.SMTPSubmission.Address, cfg.SMTPSubmission.Port)+" (STARTTLS submission)")
	}
	if cfg.SMTPS.Enabled && cfg.SMTPS.Port > 0 && cfg.Server.SSL.Enabled {
		addresses = append(addresses, netAddress(cfg.SMTPS.Address, cfg.SMTPS.Port)+" (implicit TLS submission)")
	}
	if len(addresses) == 0 {
		return "disabled"
	}
	return strings.Join(addresses, "; ")
}

func (a *App) adminMaintenancePage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := a.configSnapshot()
	response := a.buildHealthResponse()
	data := adminMaintenancePageData{Status: response.Status, Mode: response.Mode, Incident: "No maintenance incident is reported", RecoveryPolicy: "Automatic self-healing policy is not exposed by the current runtime configuration", AdminPath: cfg.Server.AdminPath}
	if response.Status == "healthy" {
		data.Status = "Normal operation"
	} else {
		data.Status = strings.ReplaceAll(response.Status, "_", " ")
	}
	data.StatusCSS = map[string]string{"healthy": "ok", "degraded": "warning", "unhealthy": "error", "maintenance": "warning"}[response.Status]
	for _, check := range response.Checks.order {
		data.Checks = append(data.Checks, healthCheckRow{Key: check, Status: response.Checks.values[check]})
	}
	var body bytes.Buffer
	if err := adminMaintenancePageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Maintenance", Body: template.HTML(body.String())}, http.StatusOK)
}

func configPort(port int) string {
	if port <= 0 {
		return "disabled"
	}
	return strconv.Itoa(port)
}

func netAddress(address string, port int) string {
	if port <= 0 {
		return "disabled"
	}
	return net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port))
}
