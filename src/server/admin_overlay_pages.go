package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/overlay"
	"github.com/webappsgo/usenexus/src/server/service"
)

type adminOverlayPageData struct {
	Status    overlay.Status
	Address   string
	Enabled   bool
	CSRF      string
	Action    string
	Message   string
	Tor       config.TorConfig
	Errors    []config.TorValidationError
	Vanity    overlay.VanityProgress
	I2P       config.I2PConfig
	I2PErrors []config.I2PValidationError
}

type adminTorSettingsPatch struct {
	UseNetwork                *bool   `json:"use_network"`
	AllowUserPreference       *bool   `json:"allow_user_preference"`
	MaxCircuits               *int    `json:"max_circuits"`
	CircuitTimeout            *int    `json:"circuit_timeout"`
	BootstrapTimeout          *int    `json:"bootstrap_timeout"`
	SafeLogging               *bool   `json:"safe_logging"`
	MaxStreamsPerCircuit      *int    `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit *bool   `json:"close_circuit_on_stream_limit"`
	BandwidthRate             *string `json:"bandwidth_rate"`
	BandwidthBurst            *string `json:"bandwidth_burst"`
	MaxMonthlyBandwidth       *string `json:"max_monthly_bandwidth"`
	NumIntroPoints            *int    `json:"num_intro_points"`
	VirtualPort               *int    `json:"virtual_port"`
}

var adminTorPageTemplate = template.Must(template.New("admin-tor-page").Parse(`<section class="section-card" aria-labelledby="tor-status-heading"><h2 id="tor-status-heading">Tor hidden service</h2><dl><dt>Status</dt><dd>{{.Status.State}}</dd><dt>Binary</dt><dd>{{if .Status.BinaryPath}}{{.Status.BinaryPath}}{{else}}Not detected{{end}}</dd><dt>Version</dt><dd>{{if .Status.BinaryVersion}}{{.Status.BinaryVersion}}{{else}}Not detected{{end}}</dd><dt>Uptime</dt><dd>{{.Status.UptimeSeconds}} seconds</dd><dt>Active circuits</dt><dd>{{.Status.CircuitsActive}}</dd><dt>Address</dt><dd>{{if .Address}}<input class="input" type="text" readonly value="{{.Address}}" aria-label="Tor onion address">{{else}}Not available{{end}}</dd></dl><p>Tor starts automatically when its binary is available. The address is shown only to authenticated administrators.</p></section>{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}{{if .Errors}}<ul class="error-list" role="alert">{{range .Errors}}<li><strong>{{.Field}}</strong>: {{.Message}}</li>{{end}}</ul>{{end}}<section class="section-card" aria-labelledby="tor-settings-heading"><h2 id="tor-settings-heading">Configuration</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>Outbound network</legend><label><input type="checkbox" name="use_network"{{if .Tor.UseNetwork}} checked{{end}}> Use Tor for outbound connections</label><label><input type="checkbox" name="allow_user_preference"{{if .Tor.AllowUserPreference}} checked{{end}}> Allow user preference</label></fieldset><fieldset><legend>Performance</legend><label>Maximum circuits <input class="input" name="max_circuits" type="number" min="1" max="128" value="{{.Tor.MaxCircuits}}"></label><label>Circuit timeout (seconds) <input class="input" name="circuit_timeout" type="number" min="10" max="300" value="{{.Tor.CircuitTimeout}}"></label><label>Bootstrap timeout (seconds) <input class="input" name="bootstrap_timeout" type="number" min="30" max="600" value="{{.Tor.BootstrapTimeout}}"></label></fieldset><fieldset><legend>Security</legend><label><input type="checkbox" name="safe_logging"{{if .Tor.SafeLogging}} checked{{end}}> Safe logging</label><label>Maximum streams per circuit <input class="input" name="max_streams_per_circuit" type="number" min="10" max="500" value="{{.Tor.MaxStreamsPerCircuit}}"></label><label><input type="checkbox" name="close_circuit_on_stream_limit"{{if .Tor.CloseCircuitOnStreamLimit}} checked{{end}}> Close circuit on stream limit</label></fieldset><fieldset><legend>Bandwidth</legend><label>Bandwidth rate <input class="input" name="bandwidth_rate" value="{{.Tor.BandwidthRate}}" required></label><label>Bandwidth burst <input class="input" name="bandwidth_burst" value="{{.Tor.BandwidthBurst}}" required></label><label>Maximum monthly bandwidth <input class="input" name="max_monthly_bandwidth" value="{{.Tor.MaxMonthlyBandwidth}}" required></label></fieldset><fieldset><legend>Hidden service</legend><label>Introduction points <input class="input" name="num_intro_points" type="number" min="3" max="10" value="{{.Tor.NumIntroPoints}}"></label><label>Virtual port <input class="input" name="virtual_port" type="number" min="1" max="65535" value="{{.Tor.VirtualPort}}"></label></fieldset><p>Saving restarts the Tor process; the hidden service will be briefly unavailable.</p><button class="btn btn-primary" type="submit">Save configuration</button></form></section><section class="section-card" aria-labelledby="tor-vanity-heading"><h2 id="tor-vanity-heading">Vanity address</h2><p>Search up to six lowercase base32 prefix characters. Your current address remains active while searching.</p>{{if eq .Vanity.State "running"}}<p role="status">Searching for {{.Vanity.Prefix}}: {{.Vanity.Attempts}} attempts at {{.Vanity.Rate}} per second; elapsed {{.Vanity.ElapsedSeconds}} seconds.</p><form method="post" action="{{.Action}}/vanity/cancel"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Cancel search</button></form>{{else}}<form method="post" action="{{.Action}}/vanity"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Prefix <input class="input" name="prefix" minlength="1" maxlength="6" pattern="[a-z2-7]{1,6}" required></label><label>Workers <input class="input" name="workers" type="number" min="1" max="{{.Vanity.Workers}}" value="{{.Vanity.Workers}}"></label><button class="btn btn-primary" type="submit">Generate vanity address</button></form>{{end}}{{if .Vanity.Candidates}}<h3>Saved candidates</h3><ul>{{range .Vanity.Candidates}}<li><code>{{.}}</code><form method="post" action="{{$.Action}}/vanity/apply"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="address" value="{{.}}"><label><input type="checkbox" name="confirm" required> Replace the current hidden-service address</label><button class="btn btn-primary" type="submit">Apply candidate</button></form></li>{{end}}</ul>{{end}}<details><summary>Generate longer vanity addresses</summary><p>For prefixes longer than six characters, use mkp224o on a trusted machine and import its keys below. CUDA builds can accelerate searches; Windows users can use WSL.</p></details></section><section class="section-card" aria-labelledby="tor-import-heading"><h2 id="tor-import-heading">Import external keys</h2><p>Upload an mkp224o secret key file or a zip containing the secret key, public key, and hostname. Imported keys are checked before activation.</p><form method="post" enctype="multipart/form-data" action="{{.Action}}/import"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Key file or zip <input class="input" type="file" name="keys" accept=".zip,.key" required></label><label><input type="checkbox" name="confirm" required> Replace the current hidden-service address after validation</label><button class="btn btn-primary" type="submit">Import and activate keys</button></form></section><section class="section-card" aria-labelledby="tor-regenerate-heading"><h2 id="tor-regenerate-heading">Regenerate address</h2><p>The current onion address will stop working and cannot be recovered.</p><form method="post" action="{{.Action}}/regenerate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="confirm" required> I understand the old address will stop working</label><button class="btn btn-danger" type="submit">Regenerate onion address</button></form></section>`))

var adminI2PPageTemplate = template.Must(template.New("admin-i2p-page").Parse(`<section class="section-card" aria-labelledby="i2p-settings-heading"><h2 id="i2p-settings-heading">I2P eepsite</h2>{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}{{if .I2PErrors}}<ul class="error-list" role="alert">{{range .I2PErrors}}<li><strong>{{.Field}}</strong>: {{.Message}}</li>{{end}}</ul>{{end}}<dl><dt>Status</dt><dd>{{.Status.State}}</dd><dt>Provider</dt><dd>{{if .Status.Provider}}{{.Status.Provider}}{{else}}none{{end}}</dd><dt>Binary path</dt><dd>{{if .Status.BinaryPath}}{{.Status.BinaryPath}}{{else}}Not detected{{end}}</dd><dt>SAM address</dt><dd>{{if .Status.SAMAddress}}{{.Status.SAMAddress}}{{else}}{{.I2P.SAMAddress}}{{end}}</dd><dt>Address</dt><dd>{{if .Address}}<code>{{.Address}}</code>{{else}}Not available{{end}}</dd><dt>Uptime</dt><dd>{{.Status.UptimeSeconds}} seconds</dd></dl><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="enabled"{{if .I2P.Enabled}} checked{{end}}> Enable I2P eepsite</label><label>i2pd binary path (blank for auto-detect) <input class="input" name="binary" value="{{.I2P.Binary}}"></label><label>SAM bridge address <input class="input" name="sam_address" value="{{.I2P.SAMAddress}}" required></label><label>Virtual port <input class="input" name="virtual_port" type="number" min="1" max="65535" value="{{.I2P.VirtualPort}}"></label><label>Inbound tunnel length <input class="input" name="inbound_length" type="number" min="0" max="7" value="{{.I2P.InboundLength}}"></label><label>Outbound tunnel length <input class="input" name="outbound_length" type="number" min="0" max="7" value="{{.I2P.OutboundLength}}"></label><label>Inbound tunnel quantity <input class="input" name="inbound_quantity" type="number" min="1" max="16" value="{{.I2P.InboundQuantity}}"></label><label>Outbound tunnel quantity <input class="input" name="outbound_quantity" type="number" min="1" max="16" value="{{.I2P.OutboundQuantity}}"></label><label>Destination signature type <select class="input" name="signature_type"><option value="7"{{if eq .I2P.SignatureType 7}} selected{{end}}>EdDSA-Ed25519 (7)</option><option value="0"{{if eq .I2P.SignatureType 0}} selected{{end}}>DSA-SHA1 (0)</option></select></label><label>Bootstrap timeout (seconds) <input class="input" name="bootstrap_timeout" type="number" min="30" max="600" value="{{.I2P.BootstrapTimeout}}"></label><p>Changing I2P settings restarts the provider. The eepsite address persists unless regenerated.</p><button class="btn btn-primary" type="submit">Save I2P settings</button></form></section>`))

func (a *App) adminTorPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	status := overlay.Status{State: "unavailable"}
	if a.overlayManager != nil {
		status, _ = a.overlayManager.Snapshot()
	}
	message := r.URL.Query().Get("status")
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminTorPage(w, r, status, a.configSnapshot().Server.Tor, "The form expired or could not be read.", nil, http.StatusForbidden)
			return
		}
		settings, validation := parseAdminTorSettingsForm(r, a.configSnapshot().Server.Tor)
		if len(validation) > 0 {
			a.renderAdminTorPage(w, r, status, settings, "Review the highlighted settings and try again.", validation, http.StatusUnprocessableEntity)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" || a.overlayManager == nil {
			a.renderAdminTorPage(w, r, status, settings, "Tor settings cannot be applied by this server process.", nil, http.StatusServiceUnavailable)
			return
		}
		previous := a.configSnapshot().Server.Tor
		if err := config.SaveTorSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save administrator Tor settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminTorPage(w, r, status, settings, "Tor settings could not be saved. Review the server configuration and try again.", nil, http.StatusBadRequest)
			return
		}
		if err := a.overlayManager.ReconfigureTor(settings); err != nil {
			if rollbackErr := config.SaveTorSettings(a.ConfigPath, previous); rollbackErr != nil {
				a.Logger.Error("restore Tor configuration after failed runtime update", "error", rollbackErr)
			}
			a.Logger.Error("apply administrator Tor settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminTorPage(w, r, status, previous, "Tor settings could not be applied. Try again after server maintenance is complete.", nil, http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Tor = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.tor_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/tor?status="+url.QueryEscape("Configuration saved. Tor is restarting."), http.StatusSeeOther)
		return
	}
	a.renderAdminTorPage(w, r, status, a.configSnapshot().Server.Tor, message, nil, http.StatusOK)
}

func (a *App) renderAdminTorPage(w http.ResponseWriter, r *http.Request, status overlay.Status, settings config.TorConfig, message string, validation []config.TorValidationError, code int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body bytes.Buffer
	vanity := overlay.VanityProgress{State: "idle", Workers: max(1, runtime.NumCPU()-1)}
	if a.overlayManager != nil {
		vanity = a.overlayManager.VanityStatus()
		if vanity.Workers == 0 {
			vanity.Workers = max(1, runtime.NumCPU()-1)
		}
	}
	data := adminOverlayPageData{Status: status, Address: a.torOnionAddress(), CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/network/tor", Message: message, Tor: settings, Errors: validation, Vanity: vanity}
	if err := adminTorPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Tor", Body: template.HTML(body.String())}, code)
}

func parseAdminTorSettingsForm(r *http.Request, current config.TorConfig) (config.TorConfig, []config.TorValidationError) {
	settings := current
	settings.UseNetwork = r.FormValue("use_network") == "on"
	settings.AllowUserPreference = r.FormValue("allow_user_preference") == "on"
	settings.SafeLogging = r.FormValue("safe_logging") == "on"
	settings.CloseCircuitOnStreamLimit = r.FormValue("close_circuit_on_stream_limit") == "on"
	settings.BandwidthRate = strings.TrimSpace(r.FormValue("bandwidth_rate"))
	settings.BandwidthBurst = strings.TrimSpace(r.FormValue("bandwidth_burst"))
	settings.MaxMonthlyBandwidth = strings.TrimSpace(r.FormValue("max_monthly_bandwidth"))
	fields := []struct {
		name string
		dest *int
	}{{"max_circuits", &settings.MaxCircuits}, {"circuit_timeout", &settings.CircuitTimeout}, {"bootstrap_timeout", &settings.BootstrapTimeout}, {"max_streams_per_circuit", &settings.MaxStreamsPerCircuit}, {"num_intro_points", &settings.NumIntroPoints}, {"virtual_port", &settings.VirtualPort}}
	var validation []config.TorValidationError
	for _, field := range fields {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(field.name)))
		if err != nil {
			validation = append(validation, config.TorValidationError{Field: field.name, Message: "Enter a whole number"})
			continue
		}
		*field.dest = value
	}
	return settings, append(validation, config.ValidateTorSettings(settings)...)
}

func (a *App) adminTorAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, a.adminTorAPIData())
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var patch adminTorSettingsPatch
		if err := decodeAdminJSON(w, r, 16384, &patch); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid Tor settings object is required.")
			return
		}
		settings := patch.apply(a.configSnapshot().Server.Tor)
		if validation := config.ValidateTorSettings(settings); len(validation) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": validation})
			return
		}
		if err := a.saveAndApplyTorSettings(settings); err != nil {
			a.Logger.Error("apply Tor settings through administrator API", "request_id", RequestIDFromContext(r.Context()), "admin", admin.Username, "error", err)
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Tor settings could not be applied.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "Configuration saved. Tor restarting...", "status": map[string]string{"state": "restarting"}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for Tor settings.")
	}
}

func (a *App) adminTorValidateAPI(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.adminAPIIdentity(r); !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	var patch adminTorSettingsPatch
	if err := decodeAdminJSON(w, r, 16384, &patch); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid Tor settings object is required.")
		return
	}
	settings := patch.apply(a.configSnapshot().Server.Tor)
	validation := config.ValidateTorSettings(settings)
	if len(validation) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": validation})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "errors": []config.TorValidationError{}})
}

func (p adminTorSettingsPatch) apply(current config.TorConfig) config.TorConfig {
	if p.UseNetwork != nil {
		current.UseNetwork = *p.UseNetwork
	}
	if p.AllowUserPreference != nil {
		current.AllowUserPreference = *p.AllowUserPreference
	}
	if p.MaxCircuits != nil {
		current.MaxCircuits = *p.MaxCircuits
	}
	if p.CircuitTimeout != nil {
		current.CircuitTimeout = *p.CircuitTimeout
	}
	if p.BootstrapTimeout != nil {
		current.BootstrapTimeout = *p.BootstrapTimeout
	}
	if p.SafeLogging != nil {
		current.SafeLogging = *p.SafeLogging
	}
	if p.MaxStreamsPerCircuit != nil {
		current.MaxStreamsPerCircuit = *p.MaxStreamsPerCircuit
	}
	if p.CloseCircuitOnStreamLimit != nil {
		current.CloseCircuitOnStreamLimit = *p.CloseCircuitOnStreamLimit
	}
	if p.BandwidthRate != nil {
		current.BandwidthRate = *p.BandwidthRate
	}
	if p.BandwidthBurst != nil {
		current.BandwidthBurst = *p.BandwidthBurst
	}
	if p.MaxMonthlyBandwidth != nil {
		current.MaxMonthlyBandwidth = *p.MaxMonthlyBandwidth
	}
	if p.NumIntroPoints != nil {
		current.NumIntroPoints = *p.NumIntroPoints
	}
	if p.VirtualPort != nil {
		current.VirtualPort = *p.VirtualPort
	}
	return current
}

func (a *App) adminTorAPIData() map[string]any {
	status := overlay.Status{State: "disabled"}
	if a.overlayManager != nil {
		status, _ = a.overlayManager.Snapshot()
	}
	state := status.State
	if status.Running {
		state = "connected"
	}
	if !status.Enabled && state == "disabled" {
		state = "not_installed"
	}
	return map[string]any{
		"status": map[string]any{"state": state, "binary_path": status.BinaryPath, "binary_version": status.BinaryVersion, "onion_address": a.torOnionAddress(), "uptime_seconds": status.UptimeSeconds, "circuits_active": status.CircuitsActive},
		"config": map[string]any{"use_network": a.configSnapshot().Server.Tor.UseNetwork, "allow_user_preference": a.configSnapshot().Server.Tor.AllowUserPreference, "max_circuits": a.configSnapshot().Server.Tor.MaxCircuits, "circuit_timeout": a.configSnapshot().Server.Tor.CircuitTimeout, "bootstrap_timeout": a.configSnapshot().Server.Tor.BootstrapTimeout, "safe_logging": a.configSnapshot().Server.Tor.SafeLogging, "max_streams_per_circuit": a.configSnapshot().Server.Tor.MaxStreamsPerCircuit, "close_circuit_on_stream_limit": a.configSnapshot().Server.Tor.CloseCircuitOnStreamLimit, "bandwidth_rate": a.configSnapshot().Server.Tor.BandwidthRate, "bandwidth_burst": a.configSnapshot().Server.Tor.BandwidthBurst, "max_monthly_bandwidth": a.configSnapshot().Server.Tor.MaxMonthlyBandwidth, "num_intro_points": a.configSnapshot().Server.Tor.NumIntroPoints, "virtual_port": a.configSnapshot().Server.Tor.VirtualPort},
	}
}

func (a *App) saveAndApplyTorSettings(settings config.TorConfig) error {
	if strings.TrimSpace(a.ConfigPath) == "" || a.overlayManager == nil {
		return errors.New("the Tor configuration cannot be applied by this server process")
	}
	previous := a.configSnapshot().Server.Tor
	if err := config.SaveTorSettings(a.ConfigPath, settings); err != nil {
		return err
	}
	if err := a.overlayManager.ReconfigureTor(settings); err != nil {
		if rollbackErr := config.SaveTorSettings(a.ConfigPath, previous); rollbackErr != nil {
			a.Logger.Error("restore Tor settings after failed runtime update", "error", rollbackErr)
		}
		return err
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Tor = settings })
	return nil
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, limit int64, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("request contains extra JSON content")
	}
	return nil
}

func (a *App) adminTorVanityAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if a.overlayManager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Tor management is unavailable.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, a.overlayManager.VanityStatus())
	case http.MethodPost:
		var input struct {
			Prefix  string `json:"prefix"`
			Workers int    `json:"workers"`
		}
		if err := decodeAdminJSON(w, r, 4096, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid prefix and worker count are required.")
			return
		}
		if err := a.overlayManager.StartVanitySearch(input.Prefix, input.Workers); err != nil {
			code := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "already running") {
				code = http.StatusConflict
			}
			writeAPIError(w, code, "VANITY_SEARCH_REJECTED", err.Error())
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.tor_vanity_started", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"prefix": strings.TrimSpace(input.Prefix), "workers": input.Workers}, Result: "success"})
		writeJSON(w, http.StatusAccepted, a.overlayManager.VanityStatus())
	case http.MethodDelete:
		a.overlayManager.CancelTorVanity()
		a.recordAudit(r, audit.Entry{Event: "admin.tor_vanity_cancelled", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, a.overlayManager.VanityStatus())
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET, POST, or DELETE for Tor vanity generation.")
	}
}

func (a *App) adminTorVanityApplyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Address string `json:"address"`
	}
	if err := decodeAdminJSON(w, r, 4096, &input); err != nil || a.overlayManager == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid saved Tor address is required.")
		return
	}
	if err := a.overlayManager.ApplyTorCandidate(input.Address); err != nil {
		a.Logger.Error("apply Tor vanity candidate", "request_id", RequestIDFromContext(r.Context()), "admin", admin.Username, "error", err)
		writeAPIError(w, http.StatusUnprocessableEntity, "TOR_CANDIDATE_REJECTED", "The saved address could not be activated.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.tor_vanity_applied", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"address": input.Address}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "status": a.adminTorAPIData()["status"]})
}

func (a *App) adminTorRegenerateAPI(w http.ResponseWriter, r *http.Request) {
	a.adminTorAddressActionAPI(w, r, true)
}

func (a *App) adminTorRestartAPI(w http.ResponseWriter, r *http.Request) {
	a.adminTorAddressActionAPI(w, r, false)
}

func (a *App) adminTorAddressActionAPI(w http.ResponseWriter, r *http.Request, regenerate bool) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	if a.overlayManager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Tor management is unavailable.")
		return
	}
	var err error
	event, message := "admin.tor_restarted", "Tor is restarting."
	if regenerate {
		event, message = "admin.tor_address_regenerated", "Tor address regenerated."
		err = a.overlayManager.RegenerateTorAddress()
	} else {
		err = a.overlayManager.ReconfigureTor(a.configSnapshot().Server.Tor)
	}
	if err != nil {
		a.Logger.Error("administrator Tor lifecycle action", "request_id", RequestIDFromContext(r.Context()), "error", err)
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Tor could not be restarted.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "message": message, "status": map[string]string{"state": "restarting"}})
}

func (a *App) adminTorImportAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	address, err := a.importAndApplyTorKeys(w, r)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "TOR_KEY_IMPORT_REJECTED", "The uploaded Tor keys are invalid or could not be activated.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.tor_keys_imported", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"address": address}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "address": address, "status": map[string]string{"state": "restarting"}})
}

func (a *App) adminTorActionPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/network/tor"
	suffix := strings.TrimPrefix(r.URL.Path, base)
	var formErr error
	if suffix == "/import" {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		formErr = r.ParseMultipartForm(64 << 10)
	} else {
		formErr = parseLimitedForm(w, r, 16384)
	}
	if formErr != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if a.overlayManager == nil {
		a.renderAdminTorPage(w, r, overlay.Status{State: "unavailable"}, a.configSnapshot().Server.Tor, "Tor management is unavailable.", nil, http.StatusServiceUnavailable)
		return
	}
	var err error
	var event string
	switch suffix {
	case "/regenerate":
		if r.FormValue("confirm") != "on" {
			err = errors.New("confirmation is required")
		} else {
			err = a.overlayManager.RegenerateTorAddress()
		}
		event = "admin.tor_address_regenerated"
	case "/vanity":
		workers, parseErr := strconv.Atoi(r.FormValue("workers"))
		if parseErr != nil {
			err = errors.New("worker count is invalid")
		} else {
			err = a.overlayManager.StartVanitySearch(r.FormValue("prefix"), workers)
		}
		event = "admin.tor_vanity_started"
	case "/vanity/cancel":
		a.overlayManager.CancelTorVanity()
		event = "admin.tor_vanity_cancelled"
	case "/vanity/apply":
		if r.FormValue("confirm") != "on" {
			err = errors.New("confirmation is required")
		} else {
			err = a.overlayManager.ApplyTorCandidate(r.FormValue("address"))
		}
		event = "admin.tor_vanity_applied"
	case "/import":
		var address string
		address, err = a.importAndApplyTorKeys(w, r)
		if err == nil {
			a.recordAudit(r, audit.Entry{Event: "admin.tor_keys_imported", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"address": address}, Result: "success"})
			http.Redirect(w, r, base+"?status="+url.QueryEscape("Imported keys activated; Tor is restarting."), http.StatusSeeOther)
			return
		}
		event = "admin.tor_keys_imported"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		message := "The requested Tor operation could not be completed."
		if suffix == "/vanity" && strings.Contains(err.Error(), "already running") {
			message = err.Error()
		} else if suffix == "/vanity" {
			message = err.Error()
		}
		status, _ := a.overlayManager.Snapshot()
		a.renderAdminTorPage(w, r, status, a.configSnapshot().Server.Tor, message, nil, http.StatusUnprocessableEntity)
		return
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	message := "Tor operation completed."
	if suffix == "/vanity" {
		message = "Vanity address search started."
	}
	http.Redirect(w, r, base+"?status="+url.QueryEscape(message), http.StatusSeeOther)
}

type adminI2PSettingsPatch struct {
	Enabled          *bool   `json:"enabled"`
	Binary           *string `json:"binary"`
	SAMAddress       *string `json:"sam_address"`
	VirtualPort      *int    `json:"virtual_port"`
	InboundLength    *int    `json:"inbound_length"`
	OutboundLength   *int    `json:"outbound_length"`
	InboundQuantity  *int    `json:"inbound_quantity"`
	OutboundQuantity *int    `json:"outbound_quantity"`
	SignatureType    *int    `json:"signature_type"`
	BootstrapTimeout *int    `json:"bootstrap_timeout"`
}

func (p adminI2PSettingsPatch) apply(current config.I2PConfig) config.I2PConfig {
	if p.Enabled != nil {
		current.Enabled = *p.Enabled
	}
	if p.Binary != nil {
		current.Binary = *p.Binary
	}
	if p.SAMAddress != nil {
		current.SAMAddress = *p.SAMAddress
	}
	if p.VirtualPort != nil {
		current.VirtualPort = *p.VirtualPort
	}
	if p.InboundLength != nil {
		current.InboundLength = *p.InboundLength
	}
	if p.OutboundLength != nil {
		current.OutboundLength = *p.OutboundLength
	}
	if p.InboundQuantity != nil {
		current.InboundQuantity = *p.InboundQuantity
	}
	if p.OutboundQuantity != nil {
		current.OutboundQuantity = *p.OutboundQuantity
	}
	if p.SignatureType != nil {
		current.SignatureType = *p.SignatureType
	}
	if p.BootstrapTimeout != nil {
		current.BootstrapTimeout = *p.BootstrapTimeout
	}
	return current
}

func (a *App) adminI2PAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		i2p := overlay.Status{}
		if a.overlayManager != nil {
			_, i2p = a.overlayManager.Snapshot()
		}
		state := i2p.State
		if i2p.Running {
			state = "running"
		}
		settings := a.configSnapshot().Server.I2P
		writeJSON(w, http.StatusOK, map[string]any{"status": map[string]any{"state": state, "provider": i2p.Provider, "binary_path": i2p.BinaryPath, "sam_address": i2p.SAMAddress, "eepsite_address": a.i2pAddress(), "uptime_seconds": i2p.UptimeSeconds}, "config": map[string]any{"enabled": settings.Enabled, "binary": settings.Binary, "sam_address": settings.SAMAddress, "virtual_port": settings.VirtualPort, "inbound_length": settings.InboundLength, "outbound_length": settings.OutboundLength, "inbound_quantity": settings.InboundQuantity, "outbound_quantity": settings.OutboundQuantity, "signature_type": settings.SignatureType, "bootstrap_timeout": settings.BootstrapTimeout}})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var patch adminI2PSettingsPatch
		if err := decodeAdminJSON(w, r, 16384, &patch); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid I2P settings object is required.")
			return
		}
		settings := patch.apply(a.configSnapshot().Server.I2P)
		if validation := config.ValidateI2PSettings(settings); len(validation) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": validation})
			return
		}
		if err := a.saveAndApplyI2PSettings(settings); err != nil {
			a.Logger.Error("apply I2P settings through administrator API", "request_id", RequestIDFromContext(r.Context()), "error", err)
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "I2P settings could not be applied.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.i2p_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "I2P settings saved. Provider restarting."})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for I2P settings.")
	}
}

func (a *App) adminI2PValidateAPI(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.adminAPIIdentity(r); !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	var patch adminI2PSettingsPatch
	if err := decodeAdminJSON(w, r, 16384, &patch); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid I2P settings object is required.")
		return
	}
	validation := config.ValidateI2PSettings(patch.apply(a.configSnapshot().Server.I2P))
	if len(validation) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": validation})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "errors": []config.I2PValidationError{}})
}

func (a *App) saveAndApplyI2PSettings(settings config.I2PConfig) error {
	if strings.TrimSpace(a.ConfigPath) == "" || a.overlayManager == nil {
		return errors.New("I2P configuration cannot be applied by this server process")
	}
	previous := a.configSnapshot().Server.I2P
	if err := config.SaveI2PSettings(a.ConfigPath, settings); err != nil {
		return err
	}
	if err := a.overlayManager.ReconfigureI2P(settings); err != nil {
		if rollbackErr := config.SaveI2PSettings(a.ConfigPath, previous); rollbackErr != nil {
			a.Logger.Error("restore I2P settings after failed runtime update", "error", rollbackErr)
		}
		return err
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.I2P = settings })
	return nil
}

func (a *App) adminI2PAddressActionAPI(w http.ResponseWriter, r *http.Request, regenerate bool) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	if a.overlayManager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "I2P management is unavailable.")
		return
	}
	var err error
	event, message := "admin.i2p_restarted", "I2P provider is restarting."
	if regenerate {
		event, message = "admin.i2p_address_regenerated", "I2P address regenerated."
		err = a.overlayManager.RegenerateI2PAddress(a.configSnapshot().Server.I2P)
	} else {
		err = a.overlayManager.ReconfigureI2P(a.configSnapshot().Server.I2P)
	}
	if err != nil {
		a.Logger.Error("administrator I2P lifecycle action", "request_id", RequestIDFromContext(r.Context()), "error", err)
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "I2P provider could not be restarted.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "message": message})
}

func (a *App) adminI2PRegenerateAPI(w http.ResponseWriter, r *http.Request) {
	a.adminI2PAddressActionAPI(w, r, true)
}
func (a *App) adminI2PRestartAPI(w http.ResponseWriter, r *http.Request) {
	a.adminI2PAddressActionAPI(w, r, false)
}

func (a *App) importAndApplyTorKeys(w http.ResponseWriter, r *http.Request) (address string, resultErr error) {
	if r.FormValue("confirm") != "on" {
		return "", errors.New("confirmation is required")
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return "", err
	}
	if r.MultipartForm != nil {
		defer func() {
			if err := r.MultipartForm.RemoveAll(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove Tor key upload files: %w", err))
			}
		}()
	}
	file, _, err := r.FormFile("keys")
	if err != nil {
		return "", err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close Tor key upload: %w", err))
		}
	}()
	content, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(content) > 1<<20 {
		return "", errors.New("the Tor key upload is too large")
	}
	var secret, public, hostname []byte
	if bytes.HasPrefix(content, []byte("PK\x03\x04")) {
		archive, zipErr := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if zipErr != nil || len(archive.File) != 3 {
			return "", errors.New("the Tor key archive must contain exactly three key files")
		}
		seen := map[string]bool{}
		for _, member := range archive.File {
			name := path.Base(member.Name)
			if path.Clean(member.Name) != name || seen[name] || member.FileInfo().IsDir() || member.UncompressedSize64 > 4096 {
				return "", errors.New("the Tor key archive contains an invalid entry")
			}
			seen[name] = true
			input, openErr := member.Open()
			if openErr != nil {
				return "", openErr
			}
			value, readErr := io.ReadAll(io.LimitReader(input, 4097))
			closeErr := input.Close()
			if readErr != nil || closeErr != nil || len(value) > 4096 {
				return "", errors.New("the Tor key archive entry could not be read")
			}
			switch name {
			case "hs_ed25519_secret_key":
				secret = value
			case "hs_ed25519_public_key":
				public = value
			case "hostname":
				hostname = value
			default:
				return "", fmt.Errorf("unsupported Tor key archive file %q", name)
			}
		}
		if len(secret) == 0 || len(public) == 0 || len(hostname) == 0 {
			return "", errors.New("the Tor key archive must contain the secret key, public key, and hostname")
		}
	} else {
		secret = content
	}
	if a.overlayManager == nil {
		return "", errors.New("the Tor manager is unavailable")
	}
	address, err = a.overlayManager.ImportTorKeyCandidate(secret, public, hostname)
	if err != nil {
		return "", err
	}
	if err := a.overlayManager.ApplyTorCandidate(address); err != nil {
		return "", err
	}
	return address, nil
}

func (a *App) adminI2PPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	status := overlay.Status{State: "disabled", Provider: "none"}
	if a.overlayManager != nil {
		_, status = a.overlayManager.Snapshot()
	}
	message := r.URL.Query().Get("status")
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminI2PPage(w, r, status, a.configSnapshot().Server.I2P.Enabled, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" || a.overlayManager == nil {
			a.renderAdminI2PPage(w, r, status, a.configSnapshot().Server.I2P.Enabled, "I2P settings cannot be applied by this server process.", http.StatusServiceUnavailable)
			return
		}
		previous := a.configSnapshot().Server.I2P
		updated, validation := parseAdminI2PSettingsForm(r, previous)
		if len(validation) > 0 {
			a.renderAdminI2PForm(w, r, status, updated, "Review the highlighted settings and try again.", validation, http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveI2PSettings(a.ConfigPath, updated); err != nil {
			a.Logger.Error("save administrator I2P setting", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminI2PForm(w, r, status, updated, "The I2P setting could not be saved. Review the server configuration and try again.", nil, http.StatusBadRequest)
			return
		}
		if err := a.overlayManager.ReconfigureI2P(updated); err != nil {
			if rollbackErr := config.SaveI2PSettings(a.ConfigPath, previous); rollbackErr != nil {
				a.Logger.Error("restore I2P configuration after failed runtime update", "error", rollbackErr)
			}
			a.Logger.Error("apply administrator I2P setting", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminI2PPage(w, r, status, previous.Enabled, "The I2P setting could not be applied. Try again after server maintenance is complete.", http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.I2P = updated })
		a.recordAudit(r, audit.Entry{Event: "admin.i2p_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		state := "disabled"
		if updated.Enabled {
			state = "starting"
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/i2p?status="+url.QueryEscape("I2P setting saved; current status: "+state), http.StatusSeeOther)
		return
	}
	a.renderAdminI2PPage(w, r, status, a.configSnapshot().Server.I2P.Enabled, message, http.StatusOK)
}

func (a *App) renderAdminI2PPage(w http.ResponseWriter, r *http.Request, status overlay.Status, enabled bool, message string, code int) {
	settings := a.configSnapshot().Server.I2P
	settings.Enabled = enabled
	a.renderAdminI2PForm(w, r, status, settings, message, nil, code)
}

func (a *App) renderAdminI2PForm(w http.ResponseWriter, r *http.Request, status overlay.Status, settings config.I2PConfig, message string, validation []config.I2PValidationError, code int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body bytes.Buffer
	data := adminOverlayPageData{Status: status, Address: a.i2pAddress(), Enabled: settings.Enabled, I2P: settings, I2PErrors: validation, CSRF: csrf, Message: message, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/network/i2p"}
	if err := adminI2PPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "I2P", Body: template.HTML(body.String())}, code)
}

func parseAdminI2PSettingsForm(r *http.Request, current config.I2PConfig) (config.I2PConfig, []config.I2PValidationError) {
	settings := current
	settings.Enabled = r.FormValue("enabled") == "on"
	settings.Binary = strings.TrimSpace(r.FormValue("binary"))
	settings.SAMAddress = strings.TrimSpace(r.FormValue("sam_address"))
	fields := []struct {
		name        string
		destination *int
	}{{"virtual_port", &settings.VirtualPort}, {"inbound_length", &settings.InboundLength}, {"outbound_length", &settings.OutboundLength}, {"inbound_quantity", &settings.InboundQuantity}, {"outbound_quantity", &settings.OutboundQuantity}, {"signature_type", &settings.SignatureType}, {"bootstrap_timeout", &settings.BootstrapTimeout}}
	var validation []config.I2PValidationError
	for _, field := range fields {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(field.name)))
		if err != nil {
			validation = append(validation, config.I2PValidationError{Field: field.name, Message: "Enter a whole number"})
			continue
		}
		*field.destination = value
	}
	return settings, append(validation, config.ValidateI2PSettings(settings)...)
}
