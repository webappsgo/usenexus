package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminAuthPageData struct {
	Title                  string
	CSRF                   string
	Action                 string
	AdminPath              string
	Family                 string
	Provider               string
	ProviderJSON           string
	Settings               config.SecurityConfig
	Session                config.SessionConfig
	Auth                   config.ExternalAuthConfig
	CertificateFingerprint string
	CertificateExpires     string
	SAML                   bool
	Message                string
	Error                  string
}

var adminAuthOverviewTemplate = template.Must(template.New("admin-auth-overview").Funcs(template.FuncMap{"hasString": func(values []string, search string) bool {
	for _, value := range values {
		if value == search {
			return true
		}
	}
	return false
}}).Parse(`<section class="section-card"><h2>Authentication settings</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="settings"><label>Idle timeout (duration)<input name="session_timeout" value="{{.Session.Admin.IdleTimeout}}" required></label><label><input type="checkbox" name="extend_on_activity"{{if .Session.ExtendOnActivity}} checked{{end}}> Extend session on activity</label><label><input type="checkbox" name="mfa_enabled"{{if .Settings.MFA.Enabled}} checked{{end}}> Require MFA for admins</label><fieldset><legend>Allowed MFA methods</legend><label><input type="checkbox" name="mfa_methods" value="totp"{{if hasString .Settings.MFA.Methods "totp"}} checked{{end}}> TOTP</label><label><input type="checkbox" name="mfa_methods" value="passkey"{{if hasString .Settings.MFA.Methods "passkey"}} checked{{end}}> Passkeys</label></fieldset><label>Minimum password length<input type="number" min="8" max="256" name="password_min_length" value="{{.Settings.Password.MinLength}}" required></label><label><input type="checkbox" name="password_uppercase"{{if .Settings.Password.RequireUppercase}} checked{{end}}> Require uppercase</label><label><input type="checkbox" name="password_lowercase"{{if .Settings.Password.RequireLowercase}} checked{{end}}> Require lowercase</label><label><input type="checkbox" name="password_number"{{if .Settings.Password.RequireNumber}} checked{{end}}> Require a number</label><label><input type="checkbox" name="password_special"{{if .Settings.Password.RequireSpecial}} checked{{end}}> Require a special character</label><label>Password max age in days (0 disables)<input type="number" min="0" name="password_max_age_days" value="{{.Settings.Password.MaxAgeDays}}"></label><label>Password history count (0 disables)<input type="number" min="0" name="password_history_count" value="{{.Settings.Password.HistoryCount}}"></label><button type="submit">Save authentication settings</button></form><h2>External identity providers</h2><p>Provider login is available to administrators. Regular-user sign-in also uses these providers when multi-user mode is enabled.</p><ul><li><a href="/server/{{.AdminPath}}/security/auth/oidc">OIDC ({{len .Auth.OIDC.Providers}} providers; family enabled: {{.Auth.OIDC.Enabled}})</a></li><li><a href="/server/{{.AdminPath}}/security/auth/ldap">LDAP ({{len .Auth.LDAP.Providers}} providers; family enabled: {{.Auth.LDAP.Enabled}})</a></li><li><a href="/server/{{.AdminPath}}/security/auth/saml">SAML ({{len .Auth.SAML.Providers}} providers; family enabled: {{.Auth.SAML.Enabled}})</a></li></ul></section>`))

var adminAuthProviderListTemplate = template.Must(template.New("admin-auth-provider-list").Funcs(template.FuncMap{"familyEnabled": authFamilyEnabled, "providersFor": authProviderNames}).Parse(`<section class="section-card"><h2>{{.Family}} providers</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<ul>{{range providersFor .Auth .Family}}<li><a href="{{$.Action}}/{{.}}">{{.}}</a></li>{{else}}<li>No providers configured.</li>{{end}}</ul><p><a href="{{.Action}}/new">Add {{.Family}} provider</a></p></section>`))

var adminAuthProviderFormTemplate = template.Must(template.New("admin-auth-provider-form").Parse(`<section class="section-card"><h2>{{if .Provider}}Edit{{else}}Add{{end}} {{.Family}} provider</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<p>Configure the provider as JSON. Credentials are encrypted in local secrets storage and are never included in provider reads. Leave a credential field blank when editing to keep its current value.</p><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="save_provider"><label for="provider-json">Provider configuration</label><textarea class="input" id="provider-json" name="provider_json" rows="32" required>{{.ProviderJSON}}</textarea><button type="submit">Save provider</button></form>{{if .Provider}}<form method="post" action="{{.Action}}/enabled"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Enabled <select name="enabled"><option value="1">Enabled</option><option value="0">Disabled</option></select></label><button type="submit">Save provider state</button></form><form method="post" action="{{.Action}}/test"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Test connection and mapping</button></form>{{if .SAML}}<section><h3>Service-provider certificate</h3><p>Fingerprint: {{.CertificateFingerprint}}</p><p>Expires: {{.CertificateExpires}}</p><p><a href="/server/{{.AdminPath}}/security/auth/saml/{{.Provider}}/metadata">Download SP metadata XML</a></p><form method="post" enctype="multipart/form-data" action="{{.Action}}/certificate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="certificate-mode">Certificate action</label><select id="certificate-mode" name="mode"><option value="upload">Upload certificate and private key</option><option value="generate">Generate a new self-signed certificate</option></select><label for="sp-certificate">Certificate PEM</label><input id="sp-certificate" type="file" name="certificate" accept=".pem,.crt,.cer"><label for="sp-private-key">Private key PEM</label><input id="sp-private-key" type="file" name="private_key" accept=".pem,.key"><button type="submit">Save certificate</button></form></section>{{end}}<form method="post" action="{{.Action}}/remove"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Type {{.Provider}} to remove it <input name="confirm" required></label><button type="submit">Remove provider</button></form>{{end}}</section>`))

func authProviderNames(settings config.ExternalAuthConfig, family string) []string {
	switch family {
	case "oidc":
		out := make([]string, 0, len(settings.OIDC.Providers))
		for _, p := range settings.OIDC.Providers {
			out = append(out, p.Name)
		}
		return out
	case "ldap":
		out := make([]string, 0, len(settings.LDAP.Providers))
		for _, p := range settings.LDAP.Providers {
			out = append(out, p.Name)
		}
		return out
	case "saml":
		out := make([]string, 0, len(settings.SAML.Providers))
		for _, p := range settings.SAML.Providers {
			out = append(out, p.Name)
		}
		return out
	}
	return nil
}
func authFamilyEnabled(settings config.ExternalAuthConfig, family string) bool {
	switch family {
	case "oidc":
		return settings.OIDC.Enabled
	case "ldap":
		return settings.LDAP.Enabled
	case "saml":
		return settings.SAML.Enabled
	}
	return false
}

// AdminAuthenticationPage serves the no-JavaScript authentication and provider management pages.
func (a *App) AdminAuthenticationPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security/auth"
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	parts := strings.Split(path, "/")
	family := ""
	provider := ""
	webAction := ""
	if len(parts) > 0 && parts[0] != "" {
		family = parts[0]
	}
	if len(parts) > 1 {
		provider = parts[1]
	}
	if family != "" && family != "oidc" && family != "ldap" && family != "saml" {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 3 && r.Method == http.MethodPost && (parts[2] == "enabled" || parts[2] == "test" || parts[2] == "remove" || parts[2] == "certificate") {
		webAction = parts[2]
	}
	metadataGet := family == "saml" && len(parts) == 3 && parts[2] == "metadata" && r.Method == http.MethodGet
	if len(parts) > 2 && !metadataGet && webAction == "" {
		http.NotFound(w, r)
		return
	}
	if family == "saml" && len(parts) == 3 && parts[2] == "metadata" && r.Method == http.MethodGet {
		provider, ok := findSAML(a.configSnapshot().Server.Auth.SAML.Providers, parts[1])
		if !ok {
			http.NotFound(w, r)
			return
		}
		metadata := samlSPMetadata(provider)
		if metadata == "" {
			http.Error(w, "SAML provider certificate is unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
		_, _ = io.WriteString(w, metadata)
		return
	}
	message := r.URL.Query().Get("status")
	problem := ""
	if r.Method == http.MethodPost {
		var formErr error
		if webAction == "certificate" {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
			formErr = r.ParseMultipartForm(4 << 20)
		} else {
			formErr = parseLimitedForm(w, r, 1<<20)
		}
		if formErr != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		action := r.FormValue("action")
		if webAction != "" {
			action = map[string]string{"enabled": "enabled", "test": "test", "remove": "delete", "certificate": "certificate"}[webAction]
		}
		switch action {
		case "settings":
			settings := a.configSnapshot().Server.Security
			timeout := strings.TrimSpace(r.FormValue("session_timeout"))
			settings.Password.MinLength, _ = strconv.Atoi(r.FormValue("password_min_length"))
			settings.Password.RequireUppercase = r.FormValue("password_uppercase") == "on"
			settings.Password.RequireLowercase = r.FormValue("password_lowercase") == "on"
			settings.Password.RequireNumber = r.FormValue("password_number") == "on"
			settings.Password.RequireSpecial = r.FormValue("password_special") == "on"
			settings.Password.MaxAgeDays, _ = strconv.Atoi(r.FormValue("password_max_age_days"))
			settings.Password.HistoryCount, _ = strconv.Atoi(r.FormValue("password_history_count"))
			settings.MFA.Enabled = r.FormValue("mfa_enabled") == "on"
			settings.MFA.Methods = r.Form["mfa_methods"]
			sessionConfig := a.configSnapshot().Server.Session
			sessionConfig.Admin.IdleTimeout, sessionConfig.User.IdleTimeout = timeout, timeout
			sessionConfig.ExtendOnActivity = r.FormValue("extend_on_activity") == "on"
			if err := config.ValidateExternalAuth(a.configSnapshot().Server.Auth, settings); err != nil {
				problem = err.Error()
			} else if err := config.SaveSecuritySettings(a.ConfigPath, settings); err != nil {
				a.internalError(w, r, err)
				return
			} else if err := config.SaveAuthSessionSettings(a.ConfigPath, sessionConfig); err != nil {
				a.internalError(w, r, err)
				return
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Security = settings })
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Session = sessionConfig })
				message = "Authentication settings saved."
				a.recordAudit(r, audit.Entry{Event: "admin.authentication_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
			}
		case "family":
			settings := a.configSnapshot().Server.Auth
			enabled := r.FormValue("family_enabled") == "on"
			switch family {
			case "oidc":
				settings.OIDC.Enabled = enabled
			case "ldap":
				settings.LDAP.Enabled = enabled
			case "saml":
				settings.SAML.Enabled = enabled
			}
			if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
				problem = err.Error()
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
				message = family + " family setting saved."
				a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_family_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family}, Result: "success"})
			}
		case "save_provider":
			if family == "" {
				http.Error(w, "provider family is required", http.StatusBadRequest)
				return
			}
			settings := a.configSnapshot().Server.Auth
			oldName := provider
			if oldName == "new" {
				oldName = ""
			}
			newProvider, err := decodeAuthProvider(family, []byte(r.FormValue("provider_json")))
			if err == nil {
				err = upsertAuthProvider(&settings, family, oldName, newProvider)
			}
			if err == nil && oldName == "" {
				settings = setProviderDefaultEnabled(settings, family, providerName(newProvider))
				err = ensureSAMLProviderCertificate(&settings, family, providerName(newProvider))
			}
			if err == nil {
				err = config.ValidateExternalAuth(settings, a.configSnapshot().Server.Security)
			}
			if err == nil {
				err = config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security)
			}
			if err != nil {
				problem = err.Error()
				break
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
			provider = providerName(newProvider)
			message = "Provider saved."
			a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_saved", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": provider}, Result: "success"})
		case "delete":
			if r.FormValue("confirm") != provider {
				problem = "Type the provider name exactly to remove it."
				break
			}
			settings := a.configSnapshot().Server.Auth
			if err := deleteAuthProvider(&settings, family, provider); err != nil {
				problem = err.Error()
			} else if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
				problem = err.Error()
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
				message = "Provider removed."
				provider = ""
				a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_deleted", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family}, Result: "success"})
			}
		case "certificate":
			if family != "saml" || provider == "" || provider == "new" {
				http.Error(w, "SAML provider is required", http.StatusBadRequest)
				return
			}
			if err := a.saveSAMLProviderCertificateForm(r, provider); err != nil {
				problem = err.Error()
			} else {
				message = "SAML service-provider certificate updated."
			}
		case "test":
			result, err := a.testAuthProvider(r.Context(), family, provider)
			if err != nil {
				problem = err.Error()
				a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_test_failed", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": provider}, Result: "failure"})
			} else {
				message = result
				a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_tested", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": provider}, Result: "success"})
			}
		case "enabled":
			value := r.FormValue("enabled")
			if value != "0" && value != "1" {
				problem = "Choose a valid provider state."
				break
			}
			settings := setAuthProviderEnabled(a.configSnapshot().Server.Auth, family, provider, value == "1")
			if err := config.ValidateExternalAuth(settings, a.configSnapshot().Server.Security); err != nil {
				problem = err.Error()
			} else if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
				problem = err.Error()
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
				message = "Provider state saved."
			}
		default:
			http.Error(w, "unsupported authentication action", http.StatusBadRequest)
			return
		}
	}
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	data := adminAuthPageData{Title: "Authentication", CSRF: csrf, AdminPath: a.configSnapshot().Server.AdminPath, Action: base, Family: strings.ToUpper(family), Provider: provider, Settings: a.configSnapshot().Server.Security, Session: a.configSnapshot().Server.Session, Auth: a.configSnapshot().Server.Auth, Message: message, Error: problem}
	if family == "" {
		var body bytes.Buffer
		if err := adminAuthOverviewTemplate.Execute(&body, data); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.writeAdminAuthPage(w, r, "Authentication", body.String(), http.StatusOK)
		return
	}
	if provider == "new" {
		data.Provider = ""
		data.Action = base + "/" + family + "/new"
		data.ProviderJSON = authProviderExample(family)
		var body bytes.Buffer
		if err := adminAuthProviderFormTemplate.Execute(&body, data); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.writeAdminAuthPage(w, r, "Add "+data.Family+" provider", body.String(), http.StatusOK)
		return
	}
	if provider == "" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data.Action = base + "/" + family
		var body bytes.Buffer
		if err := adminAuthProviderListTemplate.Execute(&body, data); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.writeAdminAuthPage(w, r, data.Family+" providers", body.String(), http.StatusOK)
		return
	}
	if provider != "new" {
		jsonData, err := marshalRedactedProvider(a.configSnapshot().Server.Auth, family, provider)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		data.ProviderJSON = jsonData
		if family == "saml" {
			data.SAML = true
			data.CertificateFingerprint, data.CertificateExpires = samlCertificateSummary(a.configSnapshot().Server.Auth.SAML.Providers, provider)
		}
	}
	data.Action = base + "/" + family
	if provider != "" {
		data.Action += "/" + provider
	}
	var body bytes.Buffer
	if err := adminAuthProviderFormTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	title := "Add " + data.Family + " provider"
	if provider != "new" && provider != "" {
		title = "Edit " + data.Family + " provider"
	}
	a.writeAdminAuthPage(w, r, title, body.String(), http.StatusOK)
}

func (a *App) writeAdminAuthPage(w http.ResponseWriter, r *http.Request, title, body string, status int) {
	language := requestLanguage(r)
	a.writeAdminUserForm(w, r, userPageData{Title: translateServerPageText(language, title), Body: translateServerPageHTML(language, body)}, status)
}

func authProviderExample(family string) string {
	var value any
	switch family {
	case "oidc":
		value = config.OIDCProvider{Name: "provider", DisplayName: "Login with provider", Enabled: true, Issuer: "https://identity.example", ClientID: "", Scopes: []string{"openid", "profile", "email"}, ClaimsMapping: map[string]string{"username": "preferred_username", "email": "email", "name": "name", "groups": "groups"}, UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}, PKCE: true, UseState: true, UseNonce: true, DiscoveryCacheTTL: "1h", ClockSkew: "2m", TokenRefreshInterval: "15m", RPInitiatedLogout: true, RevokeSessionsOnDelete: true}
	case "ldap":
		value = config.LDAPProvider{Name: "provider", DisplayName: "Corporate LDAP", Enabled: true, Server: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", BindDN: "cn=readonly,dc=example,dc=com", UserFilter: "(uid={username})", Attributes: map[string]string{"username": "uid", "email": "mail", "name": "cn", "groups": "memberOf"}, UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}, TLSMode: "ldaps", TLSVerify: true, ConnectTimeout: "5s", RequestTimeout: "10s", Pool: config.LDAPPoolConfig{MaxConns: 10, MaxIdle: 5, Reconnect: true}, PageSize: 500, BindFailureBackoff: "30s"}
	case "saml":
		value = config.SAMLProvider{Name: "provider", DisplayName: "Login with provider", Enabled: true, IDPMetadataURL: "https://identity.example/metadata", SPEntityID: "https://app.example/server/auth/saml/provider/metadata", ACSURL: "https://app.example/server/auth/saml/provider/acs", SignRequests: true, ClockSkew: "2m", AttributeMapping: map[string]string{"username": "uid", "email": "mail", "name": "displayName", "groups": "groups", "external_id": ""}, UsernameResolution: config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}, NameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", AutoGenerateCert: true, CertExpiryDays: 3650, SLOEnabled: true}
	}
	data, _ := json.MarshalIndent(value, "", "  ")
	return string(data)
}

func decodeAuthProvider(family string, data []byte) (any, error) {
	switch family {
	case "oidc":
		var p config.OIDCProvider
		err := json.Unmarshal(data, &p)
		return p, err
	case "ldap":
		var p config.LDAPProvider
		err := json.Unmarshal(data, &p)
		return p, err
	case "saml":
		var p config.SAMLProvider
		err := json.Unmarshal(data, &p)
		return p, err
	default:
		return nil, errors.New("unknown provider family")
	}
}
func providerName(value any) string {
	switch p := value.(type) {
	case config.OIDCProvider:
		return p.Name
	case config.LDAPProvider:
		return p.Name
	case config.SAMLProvider:
		return p.Name
	}
	return ""
}
func upsertAuthProvider(settings *config.ExternalAuthConfig, family, oldName string, value any) error {
	switch family {
	case "oidc":
		p := value.(config.OIDCProvider)
		if p.ClientSecret == "" && oldName != "" {
			if old, ok := findOIDC(settings.OIDC.Providers, oldName); ok {
				p.ClientSecret = old.ClientSecret
			}
		}
		if oldName != "" && oldName != p.Name {
			return errors.New("provider name cannot be changed")
		}
		if oldName == "" {
			settings.OIDC.Providers = append(settings.OIDC.Providers, p)
		} else {
			for i := range settings.OIDC.Providers {
				if settings.OIDC.Providers[i].Name == oldName {
					settings.OIDC.Providers[i] = p
					return nil
				}
			}
			return errors.New("provider not found")
		}
	case "ldap":
		p := value.(config.LDAPProvider)
		if p.BindPassword == "" && oldName != "" {
			if old, ok := findLDAP(settings.LDAP.Providers, oldName); ok {
				p.BindPassword = old.BindPassword
			}
		}
		if oldName != "" && oldName != p.Name {
			return errors.New("provider name cannot be changed")
		}
		if oldName == "" {
			settings.LDAP.Providers = append(settings.LDAP.Providers, p)
		} else {
			for i := range settings.LDAP.Providers {
				if settings.LDAP.Providers[i].Name == oldName {
					settings.LDAP.Providers[i] = p
					return nil
				}
			}
			return errors.New("provider not found")
		}
	case "saml":
		p := value.(config.SAMLProvider)
		if p.SPPrivateKeyPEM == "" && oldName != "" {
			if old, ok := findSAML(settings.SAML.Providers, oldName); ok {
				p.SPPrivateKeyPEM = old.SPPrivateKeyPEM
				if p.SPCertificatePEM == "" {
					p.SPCertificatePEM = old.SPCertificatePEM
				}
			}
		}
		if oldName != "" && oldName != p.Name {
			return errors.New("provider name cannot be changed")
		}
		if oldName == "" {
			settings.SAML.Providers = append(settings.SAML.Providers, p)
		} else {
			for i := range settings.SAML.Providers {
				if settings.SAML.Providers[i].Name == oldName {
					settings.SAML.Providers[i] = p
					return nil
				}
			}
			return errors.New("provider not found")
		}
	default:
		return errors.New("unknown provider family")
	}
	return nil
}
func deleteAuthProvider(settings *config.ExternalAuthConfig, family, name string) error {
	switch family {
	case "oidc":
		for i, p := range settings.OIDC.Providers {
			if p.Name == name {
				settings.OIDC.Providers = append(settings.OIDC.Providers[:i], settings.OIDC.Providers[i+1:]...)
				return nil
			}
		}
	case "ldap":
		for i, p := range settings.LDAP.Providers {
			if p.Name == name {
				settings.LDAP.Providers = append(settings.LDAP.Providers[:i], settings.LDAP.Providers[i+1:]...)
				return nil
			}
		}
	case "saml":
		for i, p := range settings.SAML.Providers {
			if p.Name == name {
				settings.SAML.Providers = append(settings.SAML.Providers[:i], settings.SAML.Providers[i+1:]...)
				return nil
			}
		}
	}
	return errors.New("provider not found")
}
func findOIDC(values []config.OIDCProvider, name string) (config.OIDCProvider, bool) {
	for _, p := range values {
		if p.Name == name {
			return p, true
		}
	}
	return config.OIDCProvider{}, false
}
func findLDAP(values []config.LDAPProvider, name string) (config.LDAPProvider, bool) {
	for _, p := range values {
		if p.Name == name {
			return p, true
		}
	}
	return config.LDAPProvider{}, false
}
func findSAML(values []config.SAMLProvider, name string) (config.SAMLProvider, bool) {
	for _, p := range values {
		if p.Name == name {
			return p, true
		}
	}
	return config.SAMLProvider{}, false
}

func marshalRedactedProvider(settings config.ExternalAuthConfig, family, name string) (string, error) {
	var value any
	switch family {
	case "oidc":
		p, ok := findOIDC(settings.OIDC.Providers, name)
		if !ok {
			return "", errors.New("provider not found")
		}
		p.ClientSecret = ""
		value = p
	case "ldap":
		p, ok := findLDAP(settings.LDAP.Providers, name)
		if !ok {
			return "", errors.New("provider not found")
		}
		p.BindPassword = ""
		value = p
	case "saml":
		p, ok := findSAML(settings.SAML.Providers, name)
		if !ok {
			return "", errors.New("provider not found")
		}
		p.SPPrivateKeyPEM = ""
		value = p
	}
	data, err := json.MarshalIndent(value, "", "  ")
	return string(data), err
}

// AdminAuthenticationSettingsAPI exposes the shared settings separately from provider CRUD.
func (a *App) AdminAuthenticationSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if r.Method != http.MethodGet && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	type providerSummary struct {
		Family      string   `json:"family"`
		Name        string   `json:"name"`
		DisplayName string   `json:"display_name"`
		Enabled     bool     `json:"enabled"`
		AdminGroups []string `json:"admin_groups"`
	}
	type response struct {
		Session     config.SessionConfig        `json:"session"`
		Password    config.PasswordPolicyConfig `json:"password"`
		MFA         config.MFAConfig            `json:"mfa"`
		OIDCEnabled bool                        `json:"oidc_enabled"`
		LDAPEnabled bool                        `json:"ldap_enabled"`
		SAMLEnabled bool                        `json:"saml_enabled"`
		Providers   []providerSummary           `json:"providers"`
	}
	current := func() response {
		auth := a.configSnapshot().Server.Auth
		providers := make([]providerSummary, 0, len(auth.OIDC.Providers)+len(auth.LDAP.Providers)+len(auth.SAML.Providers))
		for _, p := range auth.OIDC.Providers {
			providers = append(providers, providerSummary{"oidc", p.Name, p.DisplayName, p.Enabled, append([]string(nil), p.AdminGroups...)})
		}
		for _, p := range auth.LDAP.Providers {
			providers = append(providers, providerSummary{"ldap", p.Name, p.DisplayName, p.Enabled, append([]string(nil), p.AdminGroups...)})
		}
		for _, p := range auth.SAML.Providers {
			providers = append(providers, providerSummary{"saml", p.Name, p.DisplayName, p.Enabled, append([]string(nil), p.AdminGroups...)})
		}
		return response{a.configSnapshot().Server.Session, a.configSnapshot().Server.Security.Password, a.configSnapshot().Server.Security.MFA, auth.OIDC.Enabled, auth.LDAP.Enabled, auth.SAML.Enabled, providers}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": current()})
	case http.MethodPatch:
		var patch struct {
			SessionTimeout   *string                      `json:"session_timeout"`
			ExtendOnActivity *bool                        `json:"extend_on_activity"`
			Password         *config.PasswordPolicyConfig `json:"password"`
			MFA              *config.MFAConfig            `json:"mfa"`
			OIDCEnabled      *bool                        `json:"oidc_enabled"`
			LDAPEnabled      *bool                        `json:"ldap_enabled"`
			SAMLEnabled      *bool                        `json:"saml_enabled"`
		}
		if err := decodeAdminJSON(w, r, 32<<10, &patch); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid authentication settings.")
			return
		}
		session := a.configSnapshot().Server.Session
		security := a.configSnapshot().Server.Security
		auth := a.configSnapshot().Server.Auth
		if patch.SessionTimeout != nil {
			session.Admin.IdleTimeout = *patch.SessionTimeout
			session.User.IdleTimeout = *patch.SessionTimeout
		}
		if patch.ExtendOnActivity != nil {
			session.ExtendOnActivity = *patch.ExtendOnActivity
		}
		if patch.Password != nil {
			security.Password = *patch.Password
		}
		if patch.MFA != nil {
			security.MFA = *patch.MFA
		}
		if patch.OIDCEnabled != nil {
			auth.OIDC.Enabled = *patch.OIDCEnabled
		}
		if patch.LDAPEnabled != nil {
			auth.LDAP.Enabled = *patch.LDAPEnabled
		}
		if patch.SAMLEnabled != nil {
			auth.SAML.Enabled = *patch.SAMLEnabled
		}
		if err := config.ValidateExternalAuth(auth, security); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.SaveSecuritySettings(a.ConfigPath, security); err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := config.SaveAuthSessionSettings(a.ConfigPath, session); err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := config.SaveExternalAuthSettings(a.ConfigPath, auth, security); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Session = session })
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security = security })
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = auth })
		a.recordAudit(r, audit.Entry{Event: "admin.authentication_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": current()})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH to manage authentication settings.")
	}
}

// AdminAuthProvidersAPI handles provider list/create/read/update/delete and test requests.
func (a *App) AdminAuthProvidersAPI(w http.ResponseWriter, r *http.Request, family string) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if r.Method != http.MethodGet && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	if family != "oidc" && family != "ldap" && family != "saml" {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Unknown authentication provider family.")
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/security/auth/" + family + "/providers"
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	if !strings.HasPrefix(r.URL.Path, base) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Provider route not found.")
		return
	}
	if tail == "" {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": redactedProviderList(a.configSnapshot().Server.Auth, family)})
		case http.MethodPost:
			value, err := decodeAuthProvider(family, readJSONBody(w, r, 1<<20))
			if err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid provider configuration.")
				return
			}
			settings := a.configSnapshot().Server.Auth
			if err := upsertAuthProvider(&settings, family, "", value); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			settings = setProviderDefaultEnabled(settings, family, providerName(value))
			if err := ensureSAMLProviderCertificate(&settings, family, providerName(value)); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.ValidateExternalAuth(settings, a.configSnapshot().Server.Security); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
			a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_created", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": providerName(value)}, Result: "success"})
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": redactedProviderList(settings, family)})
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or POST on the provider collection.")
		}
		return
	}
	parts := strings.Split(tail, "/")
	name, err := url.PathUnescape(parts[0])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid provider name.")
		return
	}
	if len(parts) == 2 && parts[1] == "test" && r.Method == http.MethodPost {
		result, err := a.testAuthProvider(r.Context(), family, name)
		if err != nil {
			a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_test_failed", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": name}, Result: "failure"})
			if errors.Is(err, errAuthProviderNotFound) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found.")
				return
			}
			writeAPIError(w, http.StatusBadGateway, "PROVIDER_TEST_FAILED", err.Error())
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_tested", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": name}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"result": result}})
		return
	}
	if len(parts) == 2 && parts[1] == "metadata" && family == "saml" && r.Method == http.MethodGet {
		provider, ok := findSAML(a.configSnapshot().Server.Auth.SAML.Providers, name)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Provider not found.")
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
		_, _ = io.WriteString(w, samlSPMetadata(provider))
		return
	}
	if len(parts) == 2 && parts[1] == "certificate" && family == "saml" && r.Method == http.MethodPost {
		a.adminSAMLProviderCertificate(w, r, admin, name)
		return
	}
	if len(parts) == 2 && parts[1] == "identities" && r.Method == http.MethodPost {
		var input struct {
			AccountType string `json:"account_type"`
			Username    string `json:"username"`
			ExternalID  string `json:"external_id"`
		}
		decoder := json.NewDecoder(bytes.NewReader(readJSONBody(w, r, 16<<10)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid identity link request.")
			return
		}
		accountID, err := a.linkProvisionedExternalIdentity(r.Context(), family, name, input.AccountType, input.Username, input.ExternalID)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "IDENTITY_LINK_FAILED", err.Error())
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.external_identity_linked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"provider": family + ":" + name, "account_type": input.AccountType, "account_id": accountID}, Result: "success"})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"provider": family + ":" + name, "account_type": input.AccountType, "username": strings.TrimSpace(input.Username)}})
		return
	}
	if len(parts) != 1 {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Provider route not found.")
		return
	}
	settings := a.configSnapshot().Server.Auth
	switch r.Method {
	case http.MethodGet:
		value, ok := providerFromSettings(settings, family, name)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Provider not found.")
			return
		}
		data, _ := marshalRedactedSingle(value, family)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": json.RawMessage(data)})
	case http.MethodPatch:
		value, err := decodeAuthProvider(family, readJSONBody(w, r, 1<<20))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid provider configuration.")
			return
		}
		if err := upsertAuthProvider(&settings, family, name, value); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.ValidateExternalAuth(settings, a.configSnapshot().Server.Security); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": name}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": redactedProviderList(settings, family)})
	case http.MethodDelete:
		if err := deleteAuthProvider(&settings, family, name); err != nil {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.auth_provider_deleted", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"family": family, "provider": name}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": name})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed for provider.")
	}
}

func (a *App) linkProvisionedExternalIdentity(ctx context.Context, family, provider, accountType, username, externalID string) (string, error) {
	if len(provider) > 64 || len(username) > 128 || len(externalID) == 0 || len(externalID) > 2048 {
		return "", errors.New("provider, username, or external identity is invalid")
	}
	providerValue, ok := providerFromSettings(a.configSnapshot().Server.Auth, family, provider)
	if !ok {
		return "", errors.New("authentication provider does not exist")
	}
	providerEnabled := false
	switch value := providerValue.(type) {
	case config.OIDCProvider:
		providerEnabled = a.configSnapshot().Server.Auth.OIDC.Enabled && value.Enabled
	case config.LDAPProvider:
		providerEnabled = a.configSnapshot().Server.Auth.LDAP.Enabled && value.Enabled
	case config.SAMLProvider:
		providerEnabled = a.configSnapshot().Server.Auth.SAML.Enabled && value.Enabled
	}
	if !providerEnabled {
		return "", errors.New("authentication provider is disabled")
	}
	username = strings.TrimSpace(username)
	if username == "" || strings.TrimSpace(externalID) != externalID {
		return "", errors.New("username and external identity are required without surrounding whitespace")
	}
	var accountID string
	switch accountType {
	case "user":
		user, err := a.Store.UserByUsername(ctx, username)
		if err != nil || user.Suspended || !user.Verified {
			return "", errors.New("an active, verified local user account is required")
		}
		accountID = user.ID
	case "admin":
		admin, err := a.Store.AdminByUsername(ctx, username)
		if err != nil || admin.Disabled {
			return "", errors.New("an active local administrator account is required")
		}
		accountID = admin.ID
	default:
		return "", errors.New("account_type must be user or admin")
	}
	providerKey := family + ":" + provider
	if _, err := a.Store.ExternalIdentityByKey(ctx, providerKey, externalID); err == nil {
		return "", errors.New("external identity is already linked")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("check external identity link: %w", err)
	}
	if _, err := a.Store.ExternalIdentityForAccount(ctx, providerKey, accountType, accountID); err == nil {
		return "", errors.New("local account already has an identity for this provider")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("check local account identity: %w", err)
	}
	if err := a.Store.LinkExternalIdentity(ctx, store.ExternalIdentity{Provider: providerKey, ExternalID: externalID, AccountType: accountType, AccountID: accountID}); err != nil {
		return "", errors.New("identity conflicts with an existing link")
	}
	return accountID, nil
}

func readJSONBody(w http.ResponseWriter, r *http.Request, limit int64) []byte {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil
	}
	return data
}
func redactedProviderList(settings config.ExternalAuthConfig, family string) []json.RawMessage {
	out := []json.RawMessage{}
	for _, name := range authProviderNames(settings, family) {
		if data, err := marshalRedactedProvider(settings, family, name); err == nil {
			out = append(out, json.RawMessage(data))
		}
	}
	return out
}
func marshalRedactedSingle(value any, family string) ([]byte, error) {
	switch p := value.(type) {
	case config.OIDCProvider:
		p.ClientSecret = ""
		return json.Marshal(p)
	case config.LDAPProvider:
		p.BindPassword = ""
		return json.Marshal(p)
	case config.SAMLProvider:
		p.SPPrivateKeyPEM = ""
		return json.Marshal(p)
	}
	return nil, fmt.Errorf("unsupported %s provider", family)
}
func providerFromSettings(settings config.ExternalAuthConfig, family, name string) (any, bool) {
	switch family {
	case "oidc":
		return findOIDC(settings.OIDC.Providers, name)
	case "ldap":
		return findLDAP(settings.LDAP.Providers, name)
	case "saml":
		return findSAML(settings.SAML.Providers, name)
	}
	return nil, false
}
func setProviderDefaultEnabled(settings config.ExternalAuthConfig, family, name string) config.ExternalAuthConfig {
	switch family {
	case "oidc":
		for i := range settings.OIDC.Providers {
			p := &settings.OIDC.Providers[i]
			if p.Name != name {
				continue
			}
			p.Enabled, p.PKCE, p.UseState, p.UseNonce, p.RPInitiatedLogout, p.RevokeSessionsOnDelete = true, true, true, true, true, true
			if p.DiscoveryCacheTTL == "" {
				p.DiscoveryCacheTTL = "1h"
			}
			if p.ClockSkew == "" {
				p.ClockSkew = "2m"
			}
			if p.TokenRefreshInterval == "" {
				p.TokenRefreshInterval = "15m"
			}
			if len(p.Scopes) == 0 {
				p.Scopes = []string{"openid", "profile", "email"}
			}
			if p.UsernameResolution.Mode == "" {
				p.UsernameResolution = config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}
			}
		}
	case "ldap":
		for i := range settings.LDAP.Providers {
			p := &settings.LDAP.Providers[i]
			if p.Name != name {
				continue
			}
			p.Enabled, p.TLSVerify, p.Pool.Reconnect = true, true, true
			if p.TLSMode == "" {
				p.TLSMode = "starttls"
			}
			if p.ConnectTimeout == "" {
				p.ConnectTimeout = "5s"
			}
			if p.RequestTimeout == "" {
				p.RequestTimeout = "10s"
			}
			if p.BindFailureBackoff == "" {
				p.BindFailureBackoff = "30s"
			}
			if p.PageSize == 0 {
				p.PageSize = 500
			}
			if p.Pool.MaxConns == 0 {
				p.Pool.MaxConns = 10
			}
			if p.Pool.MaxIdle == 0 {
				p.Pool.MaxIdle = 5
			}
			if p.UsernameResolution.Mode == "" {
				p.UsernameResolution = config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}
			}
		}
	case "saml":
		for i := range settings.SAML.Providers {
			p := &settings.SAML.Providers[i]
			if p.Name != name {
				continue
			}
			p.Enabled, p.SLOEnabled = true, true
			if p.SPCertPath == "" && p.SPKeyPath == "" && p.SPCertificatePEM == "" {
				p.AutoGenerateCert = true
			}
			if p.CertExpiryDays <= 0 {
				p.CertExpiryDays = 3650
			}
			if p.ClockSkew == "" {
				p.ClockSkew = "2m"
			}
			if p.NameIDFormat == "" {
				p.NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
			}
			if p.UsernameResolution.Mode == "" {
				p.UsernameResolution = config.UsernameResolutionConfig{Mode: "prompt_on_first_login", AllowCustomOnFirstLogin: true}
			}
		}
	}
	return settings
}

func setAuthProviderEnabled(settings config.ExternalAuthConfig, family, name string, enabled bool) config.ExternalAuthConfig {
	switch family {
	case "oidc":
		for i := range settings.OIDC.Providers {
			if settings.OIDC.Providers[i].Name == name {
				settings.OIDC.Providers[i].Enabled = enabled
			}
		}
	case "ldap":
		for i := range settings.LDAP.Providers {
			if settings.LDAP.Providers[i].Name == name {
				settings.LDAP.Providers[i].Enabled = enabled
			}
		}
	case "saml":
		for i := range settings.SAML.Providers {
			if settings.SAML.Providers[i].Name == name {
				settings.SAML.Providers[i].Enabled = enabled
			}
		}
	}
	return settings
}

func ensureSAMLProviderCertificate(settings *config.ExternalAuthConfig, family, name string) error {
	if family != "saml" {
		return nil
	}
	for i := range settings.SAML.Providers {
		p := &settings.SAML.Providers[i]
		if p.Name != name || !p.AutoGenerateCert || p.SPPrivateKeyPEM != "" {
			continue
		}
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return fmt.Errorf("generate SAML SP key: %w", err)
		}
		now := time.Now().UTC()
		templateCert := x509.Certificate{SerialNumber: new(big.Int).SetInt64(now.UnixNano()), Subject: pkix.Name{CommonName: p.DisplayName}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Duration(p.CertExpiryDays) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, &templateCert, &templateCert, &key.PublicKey, key)
		if err != nil {
			return fmt.Errorf("create SAML SP certificate: %w", err)
		}
		p.SPCertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		p.SPPrivateKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	}
	return nil
}

func (a *App) adminSAMLProviderCertificate(w http.ResponseWriter, r *http.Request, admin store.Admin, name string) {
	settings := a.configSnapshot().Server.Auth
	provider, ok := findSAML(settings.SAML.Providers, name)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Provider not found.")
		return
	}
	var input struct {
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
		Regenerate  bool   `json:"regenerate"`
	}
	if err := decodeAdminJSON(w, r, 1<<20, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide a certificate/private key pair or request regeneration.")
		return
	}
	if input.Regenerate {
		provider.SPPrivateKeyPEM = ""
		provider.SPCertificatePEM = ""
		provider.AutoGenerateCert = true
		settings.SAML.Providers[indexSAML(settings.SAML.Providers, name)] = provider
		if err := ensureSAMLProviderCertificate(&settings, "saml", name); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "CERTIFICATE_FAILED", err.Error())
			return
		}
	} else {
		if _, err := tls.X509KeyPair([]byte(input.Certificate), []byte(input.PrivateKey)); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE", "The certificate and private key do not match or are invalid.")
			return
		}
		provider.SPCertificatePEM = input.Certificate
		provider.SPPrivateKeyPEM = input.PrivateKey
		provider.AutoGenerateCert = false
		index := indexSAML(settings.SAML.Providers, name)
		settings.SAML.Providers[index] = provider
	}
	if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
	provider, _ = findSAML(settings.SAML.Providers, name)
	a.recordAudit(r, audit.Entry{Event: "admin.saml_certificate_updated", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"provider": name}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider": name, "certificate": provider.SPCertificatePEM})
}
func indexSAML(values []config.SAMLProvider, name string) int {
	for i, p := range values {
		if p.Name == name {
			return i
		}
	}
	return -1
}

func (a *App) saveSAMLProviderCertificateForm(r *http.Request, name string) error {
	settings := a.configSnapshot().Server.Auth
	index := indexSAML(settings.SAML.Providers, name)
	if index < 0 {
		return errors.New("SAML provider not found")
	}
	provider := settings.SAML.Providers[index]
	switch r.FormValue("mode") {
	case "generate":
		provider.SPPrivateKeyPEM, provider.SPCertificatePEM, provider.AutoGenerateCert = "", "", true
		settings.SAML.Providers[index] = provider
		settings = setProviderDefaultEnabled(settings, "saml", name)
		if err := ensureSAMLProviderCertificate(&settings, "saml", name); err != nil {
			return err
		}
	case "upload":
		certificate, err := readSAMLFormFile(r, "certificate")
		if err != nil {
			return err
		}
		privateKey, err := readSAMLFormFile(r, "private_key")
		if err != nil {
			return err
		}
		certificate, privateKey = strings.TrimSpace(certificate), strings.TrimSpace(privateKey)
		if _, err := tls.X509KeyPair([]byte(certificate), []byte(privateKey)); err != nil {
			return errors.New("certificate and private key must be a valid matching PEM pair")
		}
		provider.SPCertificatePEM, provider.SPPrivateKeyPEM, provider.AutoGenerateCert = certificate, privateKey, false
		settings.SAML.Providers[index] = provider
	default:
		return errors.New("choose whether to generate or upload the SAML certificate")
	}
	if err := config.SaveExternalAuthSettings(a.ConfigPath, settings, a.configSnapshot().Server.Security); err != nil {
		return err
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Auth = settings })
	if _, admin, ok := a.currentAdmin(r); ok {
		a.recordAudit(r, audit.Entry{Event: "admin.saml_certificate_updated", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"provider": name}, Result: "success"})
	}
	return nil
}

func readSAMLFormFile(r *http.Request, field string) (result string, resultErr error) {
	file, _, err := r.FormFile(field)
	if err != nil {
		return "", errors.New("certificate and private key files are required")
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close uploaded SAML file: %w", err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return "", errors.New("certificate file exceeds the 1 MiB limit")
	}
	return string(data), nil
}

func samlCertificateSummary(providers []config.SAMLProvider, name string) (string, string) {
	provider, ok := findSAML(providers, name)
	if !ok {
		return "Not configured", "Not configured"
	}
	block, _ := pem.Decode([]byte(provider.SPCertificatePEM))
	if block == nil {
		return "Not configured", "Not configured"
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "Invalid certificate", "Invalid certificate"
	}
	fingerprint := sha256.Sum256(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(fingerprint[:])), certificate.NotAfter.UTC().Format(time.RFC3339)
}

func samlSPMetadata(p config.SAMLProvider) string {
	certificate, _ := pem.Decode([]byte(p.SPCertificatePEM))
	if certificate == nil {
		return ""
	}
	entityID, acsURL := template.HTMLEscapeString(p.SPEntityID), template.HTMLEscapeString(p.ACSURL)
	signed := strconv.FormatBool(p.SignRequests)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s"><md:SPSSODescriptor AuthnRequestsSigned="%s" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>`, entityID, signed, base64.StdEncoding.EncodeToString(certificate.Bytes), acsURL)
}

var errAuthProviderNotFound = errors.New("provider not found")

func (a *App) testAuthProvider(ctx context.Context, family, name string) (result string, resultErr error) {
	switch family {
	case "oidc":
		p, ok := findOIDC(a.configSnapshot().Server.Auth.OIDC.Providers, name)
		if !ok {
			return "", errAuthProviderNotFound
		}
		u, err := url.Parse(strings.TrimSuffix(p.Issuer, "/") + "/.well-known/openid-configuration")
		if err != nil {
			return "", err
		}
		if err := validateProviderTarget(ctx, u); err != nil {
			return "", err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", err
		}
		client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many OIDC discovery redirects")
			}
			return validateProviderTarget(req.Context(), req.URL)
		}}
		response, err := client.Do(request)
		if err != nil {
			return "", fmt.Errorf("OIDC discovery request failed: %w", err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close OIDC discovery response: %w", err))
			}
		}()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return "", fmt.Errorf("OIDC discovery returned HTTP %d", response.StatusCode)
		}
		var discovery struct {
			Issuer        string `json:"issuer"`
			JWKS          string `json:"jwks_uri"`
			Authorization string `json:"authorization_endpoint"`
			Token         string `json:"token_endpoint"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&discovery); err != nil {
			return "", fmt.Errorf("invalid OIDC discovery document: %w", err)
		}
		if discovery.Issuer == "" || discovery.JWKS == "" || discovery.Authorization == "" || discovery.Token == "" {
			return "", errors.New("OIDC discovery is missing required endpoints")
		}
		if discovery.Issuer != p.Issuer {
			return "", errors.New("OIDC discovery issuer does not match configured issuer")
		}
		for _, endpoint := range []string{discovery.JWKS, discovery.Authorization, discovery.Token} {
			target, err := url.Parse(endpoint)
			if err != nil {
				return "", err
			}
			if err := validateProviderTarget(ctx, target); err != nil {
				return "", errors.New("OIDC discovery contains an unsafe endpoint")
			}
		}
		return "OIDC discovery, issuer, authorization, token, and JWKS endpoints verified", nil
	case "saml":
		p, ok := findSAML(a.configSnapshot().Server.Auth.SAML.Providers, name)
		if !ok {
			return "", errAuthProviderNotFound
		}
		data := []byte(p.IDPMetadataXML)
		if p.IDPMetadataURL != "" {
			u, err := url.Parse(p.IDPMetadataURL)
			if err != nil {
				return "", err
			}
			if err := validateProviderTarget(ctx, u); err != nil {
				return "", err
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if err != nil {
				return "", err
			}
			client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 3 {
					return errors.New("too many SAML metadata redirects")
				}
				return validateProviderTarget(req.Context(), req.URL)
			}}
			response, err := client.Do(request)
			if err != nil {
				return "", fmt.Errorf("SAML metadata fetch failed: %w", err)
			}
			defer func() {
				if err := response.Body.Close(); err != nil {
					resultErr = errors.Join(resultErr, fmt.Errorf("close SAML metadata response: %w", err))
				}
			}()
			if response.StatusCode < 200 || response.StatusCode >= 300 {
				return "", fmt.Errorf("SAML metadata returned HTTP %d", response.StatusCode)
			}
			data, err = io.ReadAll(io.LimitReader(response.Body, 2<<20))
			if err != nil {
				return "", err
			}
		}
		var metadata struct {
			XMLName  xml.Name `xml:"EntityDescriptor"`
			EntityID string   `xml:"entityID,attr"`
			IDP      struct {
				SSO []struct {
					Binding  string `xml:"Binding,attr"`
					Location string `xml:"Location,attr"`
				} `xml:"SingleSignOnService"`
				Keys []struct {
					Use string `xml:"use,attr"`
				} `xml:"KeyDescriptor"`
			} `xml:"IDPSSODescriptor"`
		}
		if err := xml.Unmarshal(data, &metadata); err != nil {
			return "", fmt.Errorf("invalid SAML IdP metadata: %w", err)
		}
		if metadata.EntityID == "" || len(metadata.IDP.SSO) == 0 {
			return "", errors.New("SAML metadata has no IdP entity ID or SSO endpoint")
		}
		if _, err := tls.X509KeyPair([]byte(p.SPCertificatePEM), []byte(p.SPPrivateKeyPEM)); err != nil {
			return "", errors.New("SAML SP certificate/private key pair is missing or invalid")
		}
		return "SAML IdP metadata, SSO endpoint, and SP certificate verified", nil
	case "ldap":
		p, ok := findLDAP(a.configSnapshot().Server.Auth.LDAP.Providers, name)
		if !ok {
			return "", errAuthProviderNotFound
		}
		return testLDAPProvider(ctx, p)
	default:
		return "", errors.New("unsupported provider family")
	}
}

func validateProviderTarget(ctx context.Context, u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("provider test URL must use HTTPS")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil {
		return fmt.Errorf("resolve provider host: %w", err)
	}
	if len(addresses) == 0 {
		return errors.New("provider host has no addresses")
	}
	for _, address := range addresses {
		ip := address.IP
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("provider host resolves to a non-public address")
		}
	}
	return nil
}

func testLDAPProvider(ctx context.Context, p config.LDAPProvider) (string, error) {
	if p.BindDN == "" || p.BindPassword == "" {
		return "", errors.New("LDAP service bind credentials are required for a connection test")
	}
	servers := append([]string{p.Server}, p.FailoverServers...)
	var failures []string
	for _, server := range servers {
		result, err := testLDAPServer(ctx, p, server)
		if err == nil {
			return result, nil
		}
		failures = append(failures, err.Error())
	}
	return "", fmt.Errorf("LDAP bind and sample lookup failed on configured servers: %s", strings.Join(failures, "; "))
}

func testLDAPServer(ctx context.Context, p config.LDAPProvider, server string) (message string, resultErr error) {
	timeout := 5 * time.Second
	if p.ConnectTimeout != "" {
		parsed, err := time.ParseDuration(p.ConnectTimeout)
		if err != nil {
			return "", errors.New("invalid LDAP connect timeout")
		}
		timeout = parsed
	}
	dialer := &net.Dialer{Timeout: timeout}
	tlsConfig := &tls.Config{ServerName: mustLDAPHost(server), MinVersion: tls.VersionTLS12}
	connection, err := ldap.DialURL(server, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	defer func() {
		if err := connection.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close LDAP test connection: %w", err))
		}
	}()
	if p.TLSMode == "starttls" {
		if err := connection.StartTLS(tlsConfig); err != nil {
			return "", fmt.Errorf("StartTLS: %w", err)
		}
	}
	if p.TLSMode == "none" && !isLoopbackHost(mustLDAPHost(server)) {
		return "", errors.New("plaintext LDAP is allowed only for a local test server")
	}
	requestTimeout := 10 * time.Second
	if p.RequestTimeout != "" {
		parsed, err := time.ParseDuration(p.RequestTimeout)
		if err != nil {
			return "", errors.New("invalid LDAP request timeout")
		}
		requestTimeout = parsed
	}
	connection.SetTimeout(requestTimeout)
	if err := connection.Bind(p.BindDN, p.BindPassword); err != nil {
		return "", errors.New("service account bind failed")
	}
	filter := strings.ReplaceAll(p.UserFilter, "{username}", "*")
	if _, err := ldap.CompileFilter(filter); err != nil {
		return "", errors.New("LDAP user filter is invalid")
	}
	attributes := make([]string, 0, 2)
	userAttr, groupAttr := p.Attributes["username"], p.Attributes["groups"]
	if userAttr != "" {
		attributes = append(attributes, userAttr)
	}
	if groupAttr != "" && groupAttr != userAttr {
		attributes = append(attributes, groupAttr)
	}
	request := ldap.NewSearchRequest(p.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, int(requestTimeout.Seconds()), false, filter, attributes, nil)
	var searchResult *ldap.SearchResult
	if p.PageSize > 0 {
		searchResult, err = connection.SearchWithPaging(request, uint32(min(p.PageSize, 1000)))
	} else {
		searchResult, err = connection.Search(request)
	}
	if err != nil {
		return "", errors.New("LDAP sample user/group lookup failed")
	}
	if len(searchResult.Entries) == 0 {
		return "", errors.New("LDAP bind succeeded, but the sample user lookup returned no entries")
	}
	groups := 0
	if groupAttr != "" {
		groups = len(searchResult.Entries[0].GetAttributeValues(groupAttr))
	}
	return fmt.Sprintf("LDAP %s connection and service bind succeeded; sample user found; %d mapped group values", p.TLSMode, groups), nil
}

func mustLDAPHost(server string) string {
	parsed, err := url.Parse(server)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
