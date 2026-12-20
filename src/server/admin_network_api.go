package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

type networkSettingsPatch struct {
	Address        *string              `json:"address"`
	Port           *int                 `json:"port"`
	TrustedProxies *trustedProxiesPatch `json:"trusted_proxies"`
}

type trustedProxiesPatch struct {
	Additional     *[]string `json:"additional"`
	ClientIPHeader *string   `json:"client_ip_header"`
}

func (a *App) adminNetworkAPI(w http.ResponseWriter, r *http.Request) {
	_, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.networkOverview()})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var patch networkSettingsPatch
		if err := decodeAdminJSON(w, r, 16384, &patch); err != nil || patch.Address == nil && patch.Port == nil && patch.TrustedProxies == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide one or more supported network settings.")
			return
		}
		current := a.configSnapshot()
		settings := config.ServerNetworkSettings{Address: current.Server.Address, Port: current.Server.Port, TrustedProxies: current.Server.TrustedProxies.Additional, ClientIPHeader: current.Server.TrustedProxies.ClientIPHeader}
		if patch.Address != nil {
			settings.Address = *patch.Address
		}
		if patch.Port != nil {
			settings.Port = *patch.Port
		}
		if patch.TrustedProxies != nil {
			if patch.TrustedProxies.Additional != nil {
				settings.TrustedProxies = *patch.TrustedProxies.Additional
			}
			if patch.TrustedProxies.ClientIPHeader != nil {
				settings.ClientIPHeader = *patch.TrustedProxies.ClientIPHeader
			}
		}
		if err := config.ValidateServerNetworkSettings(settings); err != nil || a.configSnapshot().Server.HTTPSPort == settings.Port {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Network settings are invalid or the HTTP port conflicts with HTTPS.")
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Server configuration cannot be saved by this process.")
			return
		}
		if err := config.SaveServerNetworkSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "Network settings could not be saved.")
			return
		}
		result, err := a.reloadConfiguration(r.Context(), a.ConfigPath)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "RELOAD_FAILED", "Network settings were saved but could not be applied. Review the configuration and restart the server.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.networkOverview(), "restart_required": result.PendingRestart})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for network settings.")
	}
}

func (a *App) networkOverview() map[string]any {
	cfg := a.configSnapshot()
	settings := config.ServerNetworkSettings{Address: cfg.Server.Address, Port: cfg.Server.Port, TrustedProxies: cfg.Server.TrustedProxies.Additional, ClientIPHeader: cfg.Server.TrustedProxies.ClientIPHeader}
	if strings.TrimSpace(a.ConfigPath) != "" {
		if saved, err := config.Load(a.ConfigPath); err == nil {
			settings = config.ServerNetworkSettings{Address: saved.Server.Address, Port: saved.Server.Port, TrustedProxies: saved.Server.TrustedProxies.Additional, ClientIPHeader: saved.Server.TrustedProxies.ClientIPHeader}
		}
	}
	pending, reasons := a.pendingRestartState()
	listeners := []map[string]any{
		{"address": cfg.Server.Address, "port": cfg.Server.Port, "protocol": "http"},
	}
	if cfg.Server.HTTPSPort > 0 {
		listeners = append(listeners, map[string]any{"address": cfg.Server.Address, "port": cfg.Server.HTTPSPort, "protocol": "https"})
	}
	if cfg.NNTP.Port > 0 {
		listeners = append(listeners, map[string]any{"address": cfg.NNTP.Address, "port": cfg.NNTP.Port, "protocol": "nntp"})
	}
	if cfg.NNTP.TLSPort > 0 {
		listeners = append(listeners, map[string]any{"address": cfg.NNTP.Address, "port": cfg.NNTP.TLSPort, "protocol": "nntps"})
	}
	if cfg.SMTPIn.Enabled && cfg.SMTPIn.Port > 0 {
		listeners = append(listeners, map[string]any{
			"address": cfg.SMTPIn.Address, "port": cfg.SMTPIn.Port, "protocol": "smtp",
			"tls_required": cfg.SMTPIn.RequireSTARTTLS, "auth_required": cfg.SMTPIn.RequireAuth,
		})
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPSubmission.Enabled && cfg.SMTPSubmission.Port > 0 {
		listeners = append(listeners, map[string]any{
			"address": cfg.SMTPSubmission.Address, "port": cfg.SMTPSubmission.Port, "protocol": "smtp-submission-starttls",
			"tls_required": true, "auth_required": true,
		})
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPS.Enabled && cfg.SMTPS.Port > 0 {
		listeners = append(listeners, map[string]any{
			"address": cfg.SMTPS.Address, "port": cfg.SMTPS.Port, "protocol": "smtps",
			"tls_required": true, "auth_required": true,
		})
	}
	tor, i2p := a.overlayManager.Snapshot()
	return map[string]any{
		"settings":         map[string]any{"address": settings.Address, "port": settings.Port, "trusted_proxies": map[string]any{"additional": settings.TrustedProxies, "client_ip_header": settings.ClientIPHeader}},
		"listeners":        listeners,
		"tls":              map[string]any{"enabled": cfg.Server.SSL.Enabled, "minimum_version": cfg.Server.SSL.MinVersion},
		"trusted_proxies":  map[string]any{"additional": settings.TrustedProxies, "client_ip_header": settings.ClientIPHeader},
		"tor":              map[string]any{"enabled": tor.Enabled, "running": tor.Running, "status": tor.State, "provider": tor.Provider, "hostname": tor.Hostname},
		"i2p":              map[string]any{"enabled": i2p.Enabled, "running": i2p.Running, "status": i2p.State, "provider": i2p.Provider, "hostname": i2p.Hostname},
		"restart_required": pending, "restart_reason": reasons,
	}
}
