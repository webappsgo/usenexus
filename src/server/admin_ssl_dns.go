package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

var dnsProviderEnvironmentMu sync.Mutex
var dnsVariableInError = regexp.MustCompile(`\b([A-Z][A-Z0-9]*_[A-Z0-9_]{0,127})\b`)

type dnsCredentialsPatch struct {
	Credentials     map[string]*string `json:"credentials"`
	Clear           bool               `json:"clear"`
	CurrentPassword string             `json:"current_password" secret:"true"`
}

func newDNSChallengeProvider(provider string, credentials map[string]string) (challenge.Provider, error) {
	if strings.TrimSpace(provider) == "" {
		return nil, errors.New("a DNS provider must be configured")
	}
	dnsProviderEnvironmentMu.Lock()
	defer dnsProviderEnvironmentMu.Unlock()
	previous := os.Environ()
	restore := func() {
		os.Clearenv()
		for _, variable := range previous {
			name, value, ok := strings.Cut(variable, "=")
			if ok {
				_ = os.Setenv(name, value)
			}
		}
	}
	defer restore()
	os.Clearenv()
	for name, value := range credentials {
		if err := os.Setenv(name, value); err != nil {
			return nil, fmt.Errorf("set DNS credential variable %s: %w", name, err)
		}
	}
	challengeProvider, err := dns.NewDNSChallengeProviderByName(provider)
	if err == nil {
		return challengeProvider, nil
	}
	if matches := dnsVariableInError.FindStringSubmatch(err.Error()); len(matches) == 2 {
		return nil, fmt.Errorf("DNS provider %s rejected variable %s", provider, matches[1])
	}
	return nil, fmt.Errorf("DNS provider %s could not be constructed", provider)
}

func supportedDNSProvider(provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	for _, supported := range dns.GetProviderCodes() {
		if provider == supported {
			return true
		}
	}
	return false
}

func listDNSCredentialStatus(configPath, provider string, credentials map[string]string) ([]config.DNSCredentialStatus, error) {
	variables, err := config.ListDNSCredentialStatus(configPath, provider)
	if err != nil || provider == "" || !supportedDNSProvider(provider) {
		return variables, err
	}
	if _, err := newDNSChallengeProvider(provider, credentials); err != nil {
		if matches := dnsVariableInError.FindStringSubmatch(err.Error()); len(matches) == 2 {
			for _, variable := range variables {
				if variable.Name == matches[1] {
					return variables, nil
				}
			}
			variables = append(variables, config.DNSCredentialStatus{Name: matches[1]})
			sort.Slice(variables, func(i, j int) bool { return variables[i].Name < variables[j].Name })
		}
	}
	return variables, nil
}

func (a *App) adminSSLDNSCredentialsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminBearerAPIRequest(w, r, r.Method == http.MethodPatch)
	if !ok {
		return
	}
	settings := a.configSnapshot().Server.SSL.LetsEncrypt
	if r.Method == http.MethodGet {
		variables, err := listDNSCredentialStatus(a.ConfigPath, settings.DNSProvider, settings.DNSCredentials)
		if err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "DNS credential status is unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"provider": settings.DNSProvider, "variables": variables, "validated_at": a.dnsValidatedAt(r.Context())})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for DNS credentials.")
		return
	}
	var patch dnsCredentialsPatch
	if err := decodeAdminJSON(w, r, 1<<20, &patch); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid DNS credentials object is required.")
		return
	}
	if !a.verifyAdminCurrentPassword(admin, patch.CurrentPassword) {
		writeAPIError(w, http.StatusForbidden, "REAUTHENTICATION_REQUIRED", "Current administrator password could not be verified.")
		return
	}
	if !supportedDNSProvider(settings.DNSProvider) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A supported DNS provider must be configured first.")
		return
	}
	if !patch.Clear {
		candidate := cloneStringMap(settings.DNSCredentials)
		for name, value := range patch.Credentials {
			if value == nil {
				delete(candidate, name)
			} else if *value != "" {
				candidate[name] = *value
			}
		}
		if _, err := newDNSChallengeProvider(settings.DNSProvider, candidate); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
	}
	currentCredentials := cloneStringMap(settings.DNSCredentials)
	_, err := config.SaveDNSCredentials(a.ConfigPath, a.configSnapshot().Server.Security, settings.DNSProvider, patch.Credentials, patch.Clear)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	changed := changedDNSCredentialNames(currentCredentials, patch.Credentials, patch.Clear)
	if len(changed) > 0 {
		_ = a.Store.DeleteAppSecret(r.Context(), "dns_validated_at")
		latest := cloneStringMap(settings.DNSCredentials)
		for name, value := range patch.Credentials {
			if value == nil {
				delete(latest, name)
			} else if *value != "" {
				latest[name] = *value
			}
		}
		if patch.Clear {
			latest = map[string]string{}
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.SSL.LetsEncrypt.DNSCredentials = latest })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": changed}, Result: "success"})
	}
	variables, err := listDNSCredentialStatus(a.ConfigPath, settings.DNSProvider, settings.DNSCredentials)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "DNS credential status could not be read after saving.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "variables": variables})
}

func (a *App) adminSSLDNSCredentialsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.SSL.LetsEncrypt
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 1<<20, "current_password"); err != nil || !a.validSessionCSRF(r, session) {
		a.renderSSLPage(w, r, a.configSnapshot().Server.SSL, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("current_password")) {
		a.renderSSLPage(w, r, a.configSnapshot().Server.SSL, "Current administrator password could not be verified.", http.StatusForbidden)
		return
	}
	if !supportedDNSProvider(settings.DNSProvider) {
		a.renderSSLPage(w, r, a.configSnapshot().Server.SSL, "Choose a supported DNS provider before saving credentials.", http.StatusUnprocessableEntity)
		return
	}
	variables, _ := listDNSCredentialStatus(a.ConfigPath, settings.DNSProvider, settings.DNSCredentials)
	updates := make(map[string]*string, len(variables))
	for _, variable := range variables {
		if value := r.FormValue(variable.Name); value != "" {
			copy := value
			updates[variable.Name] = &copy
		}
	}
	names := r.Form["credential_name"]
	values := r.Form["credential_value"]
	for index, name := range names {
		if index >= len(values) || strings.TrimSpace(name) == "" || values[index] == "" {
			continue
		}
		copy := values[index]
		updates[strings.TrimSpace(name)] = &copy
	}
	if r.FormValue("clear") != "on" {
		candidate := cloneStringMap(settings.DNSCredentials)
		for name, value := range updates {
			candidate[name] = *value
		}
		if _, err := newDNSChallengeProvider(settings.DNSProvider, candidate); err != nil {
			a.renderSSLPage(w, r, a.configSnapshot().Server.SSL, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	currentCredentials := cloneStringMap(settings.DNSCredentials)
	_, err := config.SaveDNSCredentials(a.ConfigPath, a.configSnapshot().Server.Security, settings.DNSProvider, updates, r.FormValue("clear") == "on")
	if err != nil {
		a.Logger.Error("save DNS credentials", "error", err)
		a.renderSSLPage(w, r, a.configSnapshot().Server.SSL, "DNS credentials could not be saved.", http.StatusServiceUnavailable)
		return
	}
	changed := changedDNSCredentialNames(currentCredentials, updates, r.FormValue("clear") == "on")
	if len(changed) > 0 {
		_ = a.Store.DeleteAppSecret(r.Context(), "dns_validated_at")
		latest := cloneStringMap(settings.DNSCredentials)
		for name, value := range updates {
			latest[name] = *value
		}
		if r.FormValue("clear") == "on" {
			latest = map[string]string{}
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.SSL.LetsEncrypt.DNSCredentials = latest })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": changed}, Result: "success"})
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/ssl?status=DNS+credentials+saved", http.StatusSeeOther)
}

func (a *App) verifyAdminCurrentPassword(admin store.Admin, password string) bool {
	return admin.PasswordHash != "" && service.VerifyPassword(admin.PasswordHash, password)
}

func cloneStringMap(values map[string]string) map[string]string {
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

func changedDNSCredentialNames(current map[string]string, updates map[string]*string, clear bool) []string {
	changed := make(map[string]struct{})
	if clear {
		for name := range current {
			changed[name] = struct{}{}
		}
	} else {
		for name, value := range updates {
			previous, exists := current[name]
			if value == nil {
				if exists {
					changed[name] = struct{}{}
				}
				continue
			}
			if *value != "" && (!exists || previous != *value) {
				changed[name] = struct{}{}
			}
		}
	}
	names := make([]string, 0, len(changed))
	for name := range changed {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (a *App) dnsValidatedAt(ctx context.Context) any {
	secret, err := a.Store.AppSecret(ctx, "dns_validated_at")
	if err != nil || secret.Value == "" {
		return nil
	}
	return secret.Value
}

func renderDNSCredentialForm(action, csrf, provider string, variables []config.DNSCredentialStatus) template.HTML {
	var body strings.Builder
	fmt.Fprintf(&body, `<section class="section-card"><h2>DNS-01 credentials</h2><p>Provider: %s. Values are write-only and stored encrypted. <a href="https://go-acme.github.io/lego/dns/%s/">Provider credential documentation</a></p><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(provider), template.HTMLEscapeString(provider), template.HTMLEscapeString(action), template.HTMLEscapeString(csrf))
	for _, variable := range variables {
		placeholder := "Not configured"
		if variable.Set {
			placeholder = "********; leave blank to keep"
		}
		fmt.Fprintf(&body, `<label>%s <input class="input" type="password" name="%s" autocomplete="new-password" placeholder="%s"></label>`, template.HTMLEscapeString(variable.Name), template.HTMLEscapeString(variable.Name), template.HTMLEscapeString(placeholder))
	}
	body.WriteString(`<h3>Additional provider variables</h3><p>Enter variable names from the provider documentation. If lego reports a missing variable, add it here.</p>`)
	for row := 0; row < 3; row++ {
		body.WriteString(`<div class="form-row"><label>Variable name <input class="input" name="credential_name" autocomplete="off"></label><label>Value <input class="input" type="password" name="credential_value" autocomplete="new-password"></label></div>`)
	}
	body.WriteString(`<label><input type="checkbox" name="clear"> Clear all DNS credentials</label><label>Current administrator password <input class="input" type="password" name="current_password" autocomplete="current-password" required></label><button class="btn btn-primary" type="submit">Save DNS credentials</button></form></section>`)
	return template.HTML(body.String())
}
