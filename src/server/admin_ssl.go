package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/nntp"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/crypto/acme/autocert"
)

type sslPageData struct {
	SSL                 config.SSLConfig
	DNSProviders        []string
	CSRF, Action, Error string
}

var sslAdminTemplate = template.Must(template.New("admin-ssl").Parse(`<section class="section-card"><h2>SSL/TLS</h2>{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="enabled"{{if .SSL.Enabled}} checked{{end}}> Enable HTTPS</label><label>Certificate path or auto <input class="input" name="cert" value="{{.SSL.Cert}}"></label><label>Private key path or auto <input class="input" name="key" value="{{.SSL.Key}}"></label><label>Minimum TLS version <select name="min_version"><option value="TLS1.2"{{if eq .SSL.MinVersion "TLS1.2"}} selected{{end}}>TLS 1.2</option><option value="TLS1.3"{{if eq .SSL.MinVersion "TLS1.3"}} selected{{end}}>TLS 1.3</option></select></label><h3>Let's Encrypt</h3><label><input type="checkbox" name="le_enabled"{{if .SSL.LetsEncrypt.Enabled}} checked{{end}}> Enable Let's Encrypt</label><label>Contact email <input class="input" type="email" name="le_email" value="{{.SSL.LetsEncrypt.Email}}"></label><label><input type="checkbox" name="le_staging"{{if .SSL.LetsEncrypt.Staging}} checked{{end}}> Use staging server</label><label>Challenge <select name="le_challenge"><option value="http-01"{{if eq .SSL.LetsEncrypt.Challenge "http-01"}} selected{{end}}>HTTP-01</option><option value="tls-alpn-01"{{if eq .SSL.LetsEncrypt.Challenge "tls-alpn-01"}} selected{{end}}>TLS-ALPN-01</option><option value="dns-01"{{if eq .SSL.LetsEncrypt.Challenge "dns-01"}} selected{{end}}>DNS-01</option></select></label><label>DNS provider <select class="input" name="dns_provider"><option value="">Select a lego provider</option>{{range .DNSProviders}}<option value="{{.}}"{{if eq $.SSL.LetsEncrypt.DNSProvider .}} selected{{end}}>{{.}}</option>{{end}}</select></label><label>Certificate domains, one host per line (blank uses the server FQDN and DOMAIN values) <textarea class="input" name="le_domains" rows="5">{{range .SSL.LetsEncrypt.Domains}}{{.}}{{"\n"}}{{end}}</textarea></label><p>DNS-01 credentials are managed separately and never shown. Domain changes apply at the next issuance or renewal. Changes to enabled, certificate, key, or minimum TLS version require a restart.</p><button class="btn btn-primary" type="submit">Save SSL settings</button></form></section>`))

func (a *App) adminSSLPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.SSL
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderSSLPage(w, r, settings, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		settings = config.SSLConfig{Enabled: r.FormValue("enabled") == "on", Cert: strings.TrimSpace(r.FormValue("cert")), Key: strings.TrimSpace(r.FormValue("key")), MinVersion: r.FormValue("min_version"), LetsEncrypt: config.LetsEncryptConfig{Enabled: r.FormValue("le_enabled") == "on", Email: strings.TrimSpace(r.FormValue("le_email")), Staging: r.FormValue("le_staging") == "on", Challenge: r.FormValue("le_challenge"), Domains: strings.FieldsFunc(r.FormValue("le_domains"), func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }), DNSProvider: strings.ToLower(strings.TrimSpace(r.FormValue("dns_provider"))), DNSCredentials: a.configSnapshot().Server.SSL.LetsEncrypt.DNSCredentials}}
		if settings.LetsEncrypt.Challenge == "dns-01" && !supportedDNSProvider(settings.LetsEncrypt.DNSProvider) {
			a.renderSSLPage(w, r, settings, "Select a supported DNS provider for DNS-01.", http.StatusUnprocessableEntity)
			return
		}
		if err := config.ValidateSSLSettings(settings); err != nil {
			a.renderSSLPage(w, r, settings, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		normalizedDomains, err := config.NormalizeLetsEncryptDomains(settings.LetsEncrypt.Domains)
		if err != nil {
			a.renderSSLPage(w, r, settings, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		settings.LetsEncrypt.Domains = normalizedDomains
		if err := config.SaveSSLSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save SSL settings", "error", err)
			a.renderSSLPage(w, r, settings, "SSL settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		if previous := a.configSnapshot().Server.SSL.LetsEncrypt.DNSProvider; previous != settings.LetsEncrypt.DNSProvider {
			_ = a.Store.DeleteAppSecret(r.Context(), "dns_validated_at")
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.SSL = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.ssl_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/ssl?status="+url.QueryEscape("SSL settings saved. Listener changes require a restart."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderSSLPage(w, r, settings, "", http.StatusOK)
}

func (a *App) renderSSLPage(w http.ResponseWriter, r *http.Request, settings config.SSLConfig, problem string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body strings.Builder
	if err := sslAdminTemplate.Execute(&body, sslPageData{SSL: settings, DNSProviders: dns.GetProviderCodes(), CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/ssl", Error: problem}); err != nil {
		a.internalError(w, r, err)
		return
	}
	variables, _ := config.ListDNSCredentialStatus(a.ConfigPath, settings.LetsEncrypt.DNSProvider)
	body.WriteString(string(renderDNSCredentialForm("/server/"+a.configSnapshot().Server.AdminPath+"/ssl/dns-credentials", csrf, settings.LetsEncrypt.DNSProvider, variables)))
	a.writeAdminUserForm(w, r, userPageData{Title: "SSL/TLS settings", Body: template.HTML(body.String()), Message: r.URL.Query().Get("status")}, status)
}

func (a *App) adminSSLAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, a.sslAPISettings(r.Context()))
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var input struct {
			Enabled     *bool `json:"enabled"`
			LetsEncrypt *struct {
				Enabled     *bool           `json:"enabled"`
				Email       *string         `json:"email"`
				Challenge   *string         `json:"challenge"`
				Domains     json.RawMessage `json:"domains"`
				DNSProvider *string         `json:"dns_provider"`
			} `json:"letsencrypt"`
		}
		if err := decodeAdminJSON(w, r, 1<<20, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid SSL settings object is required.")
			return
		}
		current := a.configSnapshot().Server.SSL
		settings := current
		if input.Enabled != nil {
			settings.Enabled = *input.Enabled
		}
		if patch := input.LetsEncrypt; patch != nil {
			if patch.Enabled != nil {
				settings.LetsEncrypt.Enabled = *patch.Enabled
			}
			if patch.Email != nil {
				settings.LetsEncrypt.Email = *patch.Email
			}
			if patch.Challenge != nil {
				settings.LetsEncrypt.Challenge = *patch.Challenge
			}
			if patch.Domains != nil {
				var domains []string
				if err := json.Unmarshal(patch.Domains, &domains); err != nil || domains == nil {
					writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Certificate domains must be a list of host names.")
					return
				}
				settings.LetsEncrypt.Domains = domains
			}
			if patch.DNSProvider != nil {
				settings.LetsEncrypt.DNSProvider = *patch.DNSProvider
			}
		}
		if settings.LetsEncrypt.Domains == nil {
			settings.LetsEncrypt.Domains = []string{}
		}
		normalizedDomains, err := config.NormalizeLetsEncryptDomains(settings.LetsEncrypt.Domains)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		settings.LetsEncrypt.Domains = normalizedDomains
		if settings.LetsEncrypt.Challenge == "dns-01" && !supportedDNSProvider(settings.LetsEncrypt.DNSProvider) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Select a supported DNS provider for DNS-01.")
			return
		}
		if err := config.SaveSSLSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if previous := a.configSnapshot().Server.SSL.LetsEncrypt.DNSProvider; previous != settings.LetsEncrypt.DNSProvider {
			_ = a.Store.DeleteAppSecret(r.Context(), "dns_validated_at")
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.SSL = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.ssl_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		status := http.StatusOK
		restartRequired := current.Enabled != settings.Enabled
		if restartRequired {
			status = http.StatusAccepted
		}
		writeJSON(w, status, map[string]any{"saved": true, "restart_required": restartRequired})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for SSL settings.")
	}
}

func (a *App) adminSSLAPIRenew(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	source, managed := a.serverCertificateSource()
	if !managed {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "CONFLICT", "message": "The server certificate is not app-managed and cannot be renewed by the app.", "source": source})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if err := a.forceServerCertificateRenewal(ctx); err != nil {
		a.recordServerCertificateAttempt(r.Context(), classifyCertificateError(err))
		a.Logger.Error("renew server TLS certificate", "error", err)
		a.notifyServerCertificateRenewalFailure(r.Context())
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "RENEWAL_FAILED", "class": classifyCertificateError(err)})
		return
	}
	a.recordServerCertificateAttempt(r.Context(), "")
	a.recordAudit(r, audit.Entry{Event: "server.ssl_certificate_renewed", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	var expires any
	if certificate, err := a.activeServerCertificate(); err == nil && len(certificate.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(certificate.Certificate[0]); err == nil {
			expires = parsed.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"renewed": true, "expires_at": expires})
}

func (a *App) recordServerCertificateAttempt(ctx context.Context, errorCode string) {
	if a.Store == nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := a.Store.SetAppSecret(writeCtx, store.AppSecret{Name: "ssl_last_attempt_at", Value: time.Now().UTC().Format(time.RFC3339Nano), Version: 1}); err != nil {
		a.Logger.Error("record server certificate attempt time", "error", err)
	}
	if errorCode == "" {
		if err := a.Store.DeleteAppSecret(writeCtx, "ssl_last_error_code"); err != nil {
			a.Logger.Error("clear server certificate error state", "error", err)
		}
		return
	}
	if err := a.Store.SetAppSecret(writeCtx, store.AppSecret{Name: "ssl_last_error_code", Value: errorCode, Version: 1}); err != nil {
		a.Logger.Error("record server certificate error state", "error", err)
	}
}

func classifyCertificateError(err error) string {
	if err == nil {
		return ""
	}
	return "issuance_failed"
}

func (a *App) sslAPISettings(ctx context.Context) map[string]any {
	ssl := a.configSnapshot().Server.SSL
	ssl.LetsEncrypt.DNSCredentials = nil
	source := a.activeServerCertificateSource()
	var expires any
	if certificate, err := a.activeServerCertificate(); err == nil && len(certificate.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(certificate.Certificate[0]); err == nil {
			expires = parsed.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	var attempted, lastError any
	if a.Store != nil {
		if secret, err := a.Store.AppSecret(ctx, "ssl_last_attempt_at"); err == nil {
			attempted = secret.Value
		}
		if secret, err := a.Store.AppSecret(ctx, "ssl_last_error_code"); err == nil {
			lastError = secret.Value
		}
	}
	letsencrypt := map[string]any{"enabled": ssl.LetsEncrypt.Enabled, "email": ssl.LetsEncrypt.Email, "challenge": ssl.LetsEncrypt.Challenge, "dns_provider": ssl.LetsEncrypt.DNSProvider, "domains": ssl.LetsEncrypt.Domains}
	return map[string]any{"enabled": ssl.Enabled, "letsencrypt": letsencrypt, "certificate_source": source, "expires_at": expires, "last_attempt_at": attempted, "last_error_code": lastError}
}

func (a *App) activeServerCertificateSource() string {
	cfg := a.configSnapshot().Server
	configDir := filepath.Dir(a.ConfigPath)
	if cfg.SSL.Cert != "" || cfg.SSL.Key != "" {
		certPath, keyPath, err := nntp.ResolveCertificate(configDir, cfg.SSL.Cert, cfg.SSL.Key, cfg.FQDN)
		if err != nil || !regularServerFile(certPath) || !regularServerFile(keyPath) {
			return "none"
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return "none"
		}
		return certificatePathSource(certPath, configDir)
	}
	path, _ := a.serverCertificateSource()
	if path == "app-managed certificate" {
		return "none"
	}
	if strings.HasPrefix(path, "/etc/letsencrypt") {
		return "system"
	}
	if strings.Contains(path, string(filepath.Separator)+"ssl"+string(filepath.Separator)+"letsencrypt") {
		return "app"
	}
	if strings.Contains(path, string(filepath.Separator)+"ssl"+string(filepath.Separator)+"local") {
		return "user"
	}
	if _, err := a.activeServerCertificate(); err != nil {
		return "none"
	}
	return "user"
}

func certificatePathSource(certPath, configDir string) string {
	clean := filepath.Clean(certPath)
	if clean == "/etc/letsencrypt" || strings.HasPrefix(clean, "/etc/letsencrypt"+string(filepath.Separator)) {
		return "system"
	}
	letsencryptPath := filepath.Join(configDir, "ssl", "letsencrypt") + string(filepath.Separator)
	if strings.HasPrefix(clean, letsencryptPath) || clean == strings.TrimSuffix(letsencryptPath, string(filepath.Separator)) {
		return "app"
	}
	return "user"
}

func (a *App) activeServerCertificate() (*tls.Certificate, error) {
	cfg := a.configSnapshot().Server
	host := serverCertificatePrimaryDomain(cfg)
	certPath, keyPath, err := nntp.ResolveCertificate(filepath.Dir(a.ConfigPath), cfg.SSL.Cert, cfg.SSL.Key, host)
	if err == nil {
		if certificate, loadErr := tls.LoadX509KeyPair(certPath, keyPath); loadErr == nil {
			return &certificate, nil
		}
	}
	if host == "" || filepath.Base(host) != host || strings.ContainsAny(host, `/\\`) {
		return nil, os.ErrNotExist
	}
	configDir := filepath.Dir(a.ConfigPath)
	for _, pair := range [][2]string{
		{filepath.Join("/etc/letsencrypt/live", host, "fullchain.pem"), filepath.Join("/etc/letsencrypt/live", host, "privkey.pem")},
		{filepath.Join(configDir, "ssl", "letsencrypt", host, "fullchain.pem"), filepath.Join(configDir, "ssl", "letsencrypt", host, "privkey.pem")},
		{filepath.Join(configDir, "ssl", "local", host, "cert.pem"), filepath.Join(configDir, "ssl", "local", host, "key.pem")},
	} {
		if cert, err := tls.LoadX509KeyPair(pair[0], pair[1]); err == nil {
			return &cert, nil
		}
	}
	return nil, os.ErrNotExist
}

func (a *App) forceServerCertificateRenewal(ctx context.Context) error {
	cfg := a.configSnapshot().Server
	mainHost := serverCertificatePrimaryDomain(cfg)
	if cfg.SSL.LetsEncrypt.Challenge == "dns-01" {
		if err := a.renewServerDNSCertificate(ctx); err != nil {
			return err
		}
		a.notifyAdmins(ctx, "ssl_renewed", "success", "SSL certificate renewed", "The server certificate was renewed successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", true)
		return nil
	}
	manager := a.currentCustomDomainACMEManager()
	if manager == nil || mainHost == "" {
		return a.renewServerCertificate(ctx)
	}
	cache := encryptedACMECache{app: a, prefix: acmeCacheNamespace(cfg.SSL.LetsEncrypt.Staging)}
	previous, previousErr := cache.Get(ctx, mainHost)
	if previousErr != nil && !errors.Is(previousErr, autocert.ErrCacheMiss) {
		return previousErr
	}
	if err := cache.Delete(ctx, mainHost); err != nil {
		return err
	}
	refreshed := a.newCustomDomainACMEManager(a.configSnapshot())
	a.installCustomDomainACMEManager(refreshed)
	hello := &tls.ClientHelloInfo{ServerName: mainHost}
	certificate, err := refreshed.GetCertificate(hello)
	if err != nil || certificate == nil || len(certificate.Certificate) == 0 {
		a.installCustomDomainACMEManager(manager)
		if previousErr == nil {
			if restoreErr := cache.Put(context.WithoutCancel(ctx), mainHost, previous); restoreErr != nil {
				if err == nil {
					err = errors.New("automatic TLS certificate renewal returned an empty certificate")
				}
				return fmt.Errorf("renew certificate: %v; restore previous certificate: %w", err, restoreErr)
			}
		}
		if err != nil {
			return fmt.Errorf("renew server TLS certificate: %w", err)
		}
		return errors.New("automatic TLS certificate renewal returned an empty certificate")
	}
	if err := persistServerCertificate(filepath.Dir(a.ConfigPath), cfg.FQDN, certificate); err != nil {
		return fmt.Errorf("persist renewed server certificate: %w", err)
	}
	a.notifyAdmins(ctx, "ssl_renewed", "success", "SSL certificate renewed", "The server certificate was renewed successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", true)
	return nil
}

func persistServerCertificate(configDir, fqdn string, certificate *tls.Certificate) error {
	if fqdn == "" || filepath.Base(fqdn) != fqdn || strings.ContainsAny(fqdn, `/\\`) || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return errors.New("renewed server certificate is incomplete or has an invalid host")
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		return fmt.Errorf("encode renewed server private key: %w", err)
	}
	var chain strings.Builder
	for _, der := range certificate.Certificate {
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return fmt.Errorf("encode renewed server certificate chain: %w", err)
		}
	}
	directory := filepath.Join(configDir, "ssl", "letsencrypt", fqdn)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create app-managed certificate directory: %w", err)
	}
	if err := writeCertificateFile(filepath.Join(directory, "fullchain.pem"), []byte(chain.String()), 0644); err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})
	if err := writeCertificateFile(filepath.Join(directory, "privkey.pem"), keyPEM, 0600); err != nil {
		return err
	}
	return nil
}

func writeCertificateFile(path string, data []byte, mode os.FileMode) (resultErr error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".certificate-*")
	if err != nil {
		return fmt.Errorf("create renewed certificate file: %w", err)
	}
	temporary := file.Name()
	fileOpen := true
	defer func() {
		if fileOpen {
			if err := file.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close temporary renewed certificate: %w", err))
			}
		}
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary renewed certificate: %w", err))
		}
	}()
	if err := file.Chmod(mode); err != nil {
		return fmt.Errorf("set renewed certificate file permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write renewed certificate file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync renewed certificate file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close renewed certificate file: %w", err)
	}
	fileOpen = false
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("install renewed certificate file: %w", err)
	}
	return nil
}

func (a *App) serverCertificateSource() (string, bool) {
	cfg := a.configSnapshot().Server
	if cfg.SSL.Cert != "" || cfg.SSL.Key != "" {
		return "configured local certificate", false
	}
	certificateHost := strings.TrimSpace(cfg.FQDN)
	if certificateHost == "" {
		certificateHost = serverCertificatePrimaryDomain(cfg)
	}
	configDir := filepath.Dir(a.ConfigPath)
	if certificateHost != "" && filepath.Base(certificateHost) == certificateHost && !strings.ContainsAny(certificateHost, `/\\`) && net.ParseIP(certificateHost) == nil {
		for _, dir := range []string{"/etc/letsencrypt/live/domain", filepath.Join("/etc/letsencrypt/live", certificateHost)} {
			cert, key := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
			if regularServerFile(cert) && regularServerFile(key) {
				return dir, false
			}
		}
		localCert := filepath.Join(configDir, "ssl", "local", certificateHost)
		if regularServerFile(filepath.Join(localCert, "cert.pem")) && regularServerFile(filepath.Join(localCert, "key.pem")) {
			return localCert, false
		}
		appCert := filepath.Join(configDir, "ssl", "letsencrypt", certificateHost)
		if cfg.SSL.Enabled && cfg.SSL.LetsEncrypt.Enabled && regularServerFile(filepath.Join(appCert, "fullchain.pem")) && regularServerFile(filepath.Join(appCert, "privkey.pem")) {
			return appCert, true
		}
		if cert, _, err := nntp.ResolveCertificate(configDir, "", "", certificateHost); err == nil {
			return filepath.Dir(cert), false
		}
	}
	if cfg.SSL.Enabled && cfg.SSL.LetsEncrypt.Enabled {
		return "app-managed certificate", true
	}
	return "no certificate configured", false
}

func regularServerFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
