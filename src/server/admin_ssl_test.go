package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestServerCertificateSource(t *testing.T) {
	tests := []struct {
		name    string
		ssl     config.SSLConfig
		fqdn    string
		managed bool
	}{
		{name: "configured local certificate", ssl: config.SSLConfig{Cert: "custom.pem"}, fqdn: "news.example.test"},
		{name: "app managed certificate", ssl: config.SSLConfig{Enabled: true, LetsEncrypt: config.LetsEncryptConfig{Enabled: true}}, fqdn: "news.example.test", managed: true},
		{name: "no certificate", fqdn: "news.example.test"},
		{name: "invalid host is not used as a path", ssl: config.SSLConfig{Enabled: true, LetsEncrypt: config.LetsEncryptConfig{Enabled: true}}, fqdn: "../outside", managed: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			app := &App{Config: config.Config{Server: config.ServerConfig{FQDN: test.fqdn, SSL: test.ssl}}, ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
			_, managed := app.serverCertificateSource()
			if managed != test.managed {
				t.Fatalf("managed = %v, want %v", managed, test.managed)
			}
		})
	}
}

func TestAdminSSLAPIReadsAndPersistsCertificateDomains(t *testing.T) {
	app := newPreferenceTestApp(t)
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  ssl:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "ssl-domains-admin", Email: "ssl-domains@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "ssl-domains-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_ssl-domains-test-token"
	if err := app.Store.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "ssl domains", TokenHash: service.HashToken(token), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(`{"enabled":true,"letsencrypt":{"enabled":false,"email":"ssl@example.test","challenge":"http-01","domains":["Example.test","www.example.test"],"dns_provider":""}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("SSL domain update returned %d: %s", response.Code, response.Body.String())
	}
	get := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/ssl", nil)
	get.Header.Set("Authorization", "Bearer "+token)
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	for _, expected := range []string{`"domains":["example.test","www.example.test"]`, `"certificate_source":"none"`, `"expires_at":null`, `"last_attempt_at":null`, `"last_error_code":null`} {
		if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), expected) {
			t.Fatalf("SSL domain GET returned %d: %s", getResponse.Code, getResponse.Body.String())
		}
	}
	partial := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(`{"letsencrypt":{"domains":[]}}`))
	partial.Header.Set("Authorization", "Bearer "+token)
	partial.Header.Set("Content-Type", "application/json")
	partialResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(partialResponse, partial)
	if partialResponse.Code != http.StatusOK || !strings.Contains(partialResponse.Body.String(), `"restart_required":false`) {
		t.Fatalf("partial SSL settings update returned %d: %s", partialResponse.Code, partialResponse.Body.String())
	}
	if app.configSnapshot().Server.SSL.LetsEncrypt.Email != "ssl@example.test" {
		t.Fatal("partial SSL settings update replaced omitted values")
	}
	for _, test := range []struct {
		body string
		want int
	}{
		{body: `{"letsencrypt":{"domains":null}}`, want: http.StatusUnprocessableEntity},
		{body: `{"certificate_source":"app"}`, want: http.StatusBadRequest},
		{body: `{"letsencrypt":{"dns_credentials":{"CF_DNS_API_TOKEN":"secret"}}}`, want: http.StatusBadRequest},
	} {
		invalid := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/ssl", strings.NewReader(test.body))
		invalid.Header.Set("Authorization", "Bearer "+token)
		invalid.Header.Set("Content-Type", "application/json")
		invalidResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(invalidResponse, invalid)
		if invalidResponse.Code != test.want {
			t.Fatalf("invalid SSL patch %s returned %d, want %d: %s", test.body, invalidResponse.Code, test.want, invalidResponse.Body.String())
		}
		if strings.Contains(invalidResponse.Body.String(), "secret") {
			t.Fatal("SSL API echoed DNS credential material")
		}
	}
}

func TestActiveServerCertificateSourceRequiresAnExistingCertificate(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.SSL.Cert = "missing/fullchain.pem"
	app.Config.Server.SSL.Key = "missing/privkey.pem"
	if got := app.activeServerCertificateSource(); got != "none" {
		t.Fatalf("missing configured certificate source = %q, want none", got)
	}
}

func TestSSLAPIReportsTheActiveAppCertificate(t *testing.T) {
	app := newPreferenceTestApp(t)
	configDir := t.TempDir()
	app.ConfigPath = filepath.Join(configDir, "server.yml")
	app.Config.Server.FQDN = "news.example.test"
	app.Config.Server.SSL.Enabled = true
	app.Config.Server.SSL.LetsEncrypt.Enabled = true
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: app.Config.Server.FQDN}, DNSNames: []string{app.Config.Server.FQDN}, NotBefore: time.Now().Add(-time.Minute), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if err := persistServerCertificate(configDir, app.Config.Server.FQDN, certificate); err != nil {
		t.Fatal(err)
	}
	settings := app.sslAPISettings(t.Context())
	if settings["certificate_source"] != "app" || settings["expires_at"] != expires.Format(time.RFC3339) {
		t.Fatalf("active SSL metadata = %#v, want app source and expiry %s", settings, expires.Format(time.RFC3339))
	}
}

func TestAdminServerCertificateRenewalRejectsLocalCertificateWithSource(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "ssl-admin", Email: "ssl@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "ssl-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_ssl-renew-test-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "ssl renewal", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app.Config.Server.SSL.Cert = "cert.pem"
	app.Config.Server.SSL.Key = "key.pem"
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"source":"configured local certificate"`) {
		t.Fatalf("local certificate renewal returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminServerCertificateRenewalFailureCreatesNotification(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.domainACMEManager = nil
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "ssl-admin", Email: "ssl@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "ssl-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_ssl-renew-failure-test-token"
	if err := app.Store.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "ssl renewal", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	app.Config.Server.FQDN = "news.example.test"
	app.Config.Server.SSL.Enabled = true
	app.Config.Server.SSL.LetsEncrypt.Enabled = true
	app.domainTLSConfig = func() *tls.Config {
		return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("certificate issuance failed: provider-secret-marker")
		}}
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/ssl/renew", nil)
	request.Host = app.Config.Server.FQDN
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), `"class":"issuance_failed"`) {
		t.Fatalf("failed certificate renewal returned %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "provider-secret-marker") {
		t.Fatal("failed certificate renewal exposed provider error detail in the response")
	}
	if attempt, err := app.Store.AppSecret(t.Context(), "ssl_last_attempt_at"); err != nil || attempt.Value == "" {
		t.Fatalf("failed certificate renewal did not record attempt time: %#v, %v", attempt, err)
	}
	if lastError, err := app.Store.AppSecret(t.Context(), "ssl_last_error_code"); err != nil || lastError.Value != "issuance_failed" {
		t.Fatalf("failed certificate renewal error metadata = %#v, %v", lastError, err)
	}
	items, err := app.Store.ListAdminNotifications(t.Context(), admin.ID, false)
	if err != nil || len(items) != 1 || items[0].Title != "SSL certificate renewal failed" {
		t.Fatalf("renewal failure notifications = %+v, %v; want one administrator alert", items, err)
	}
	if strings.Contains(items[0].Message, "provider-secret-marker") {
		t.Fatal("renewal failure notification exposed provider error detail")
	}
}

func TestScheduledServerCertificateRenewalCreatesSuccessNotification(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "ssl-success-admin", Email: "ssl-success@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "ssl-success-admin")
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Server.FQDN = "news.example.test"
	app.Config.Server.SSL.Enabled = true
	app.Config.Server.SSL.LetsEncrypt.Enabled = true
	app.domainTLSConfig = func() *tls.Config {
		return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{{1}}}, nil
		}}
	}
	if err := app.renewServerCertificate(t.Context()); err != nil {
		t.Fatal(err)
	}
	items, err := app.Store.ListAdminNotifications(t.Context(), admin.ID, false)
	if err != nil || len(items) != 1 || items[0].Title != "SSL certificate renewed" {
		t.Fatalf("renewal success notifications = %+v, %v; want one administrator notice", items, err)
	}
}

func TestPersistServerCertificateWritesProtectedKeyAndFullChain(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "news.example.test"}, DNSNames: []string{"news.example.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if err := persistServerCertificate(configDir, "news.example.test", &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(configDir, "ssl", "letsencrypt", "news.example.test")
	chain, err := os.ReadFile(filepath.Join(directory, "fullchain.pem"))
	if err != nil || !strings.Contains(string(chain), "BEGIN CERTIFICATE") {
		t.Fatalf("full chain missing or invalid: %v", err)
	}
	info, err := os.Stat(filepath.Join(directory, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %04o, want 0600", info.Mode().Perm())
	}
}
