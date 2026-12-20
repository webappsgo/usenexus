package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestNormalizeCustomDomain(t *testing.T) {
	cfg := storeDomainConfig{
		allowApex: true, allowSubdomain: true, allowWildcard: true,
		reserved:        []string{"localhost", "*.local", "*.test"},
		blockedPatterns: []string{`.*\.(gov|mil|edu)$`},
	}
	tests := []struct {
		name     string
		input    string
		want     string
		apex     bool
		wildcard bool
		wantErr  string
	}{
		{name: "apex", input: "Example.COM.", want: "example.com", apex: true},
		{name: "subdomain", input: "Blog.Example.com", want: "blog.example.com"},
		{name: "wildcard", input: "*.example.com", want: "*.example.com", wildcard: true},
		{name: "invalid label", input: "bad..example.com", wantErr: "DOMAIN_INVALID"},
		{name: "address", input: "127.0.0.1", wantErr: "DOMAIN_INVALID"},
		{name: "path", input: "example.com/path", wantErr: "DOMAIN_INVALID"},
		{name: "reserved suffix", input: "host.example.test", wantErr: "DOMAIN_RESERVED"},
		{name: "blocked suffix", input: "agency.gov", wantErr: "DOMAIN_RESERVED"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, apex, wildcard, err := normalizeCustomDomain(cfg, test.input)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("normalizeCustomDomain(%q) error = %v, want %s", test.input, err, test.wantErr)
				}
				return
			}
			if err != nil || got != test.want || apex != test.apex || wildcard != test.wildcard {
				t.Fatalf("normalizeCustomDomain(%q) = %q, %t, %t, %v", test.input, got, apex, wildcard, err)
			}
		})
	}
	cfg.allowWildcard = false
	if _, _, _, err := normalizeCustomDomain(cfg, "*.example.com"); err == nil || err.Error() != "DOMAIN_INVALID" {
		t.Fatalf("wildcard accepted when disabled: %v", err)
	}
	cfg.allowApex = false
	if _, _, _, err := normalizeCustomDomain(cfg, "example.com"); err == nil || err.Error() != "DOMAIN_INVALID" {
		t.Fatalf("apex accepted when disabled: %v", err)
	}
	cfg.allowSubdomain = false
	if _, _, _, err := normalizeCustomDomain(cfg, "blog.example.com"); err == nil || err.Error() != "DOMAIN_INVALID" {
		t.Fatalf("subdomain accepted when disabled: %v", err)
	}
}

func TestCustomDomainACMEManagerUsesReloadedAccountAndRenewalSettings(t *testing.T) {
	cfg := config.Default()
	cfg.Server.SSL.LetsEncrypt = config.LetsEncryptConfig{Enabled: true, Email: "ops@example.org", Staging: true, Challenge: "tls-alpn-01"}
	cfg.Server.Features.CustomDomains.SSLRenewalDays = 14
	app := &App{Config: cfg}
	manager := app.newCustomDomainACMEManager(cfg)
	if manager.Email != "ops@example.org" || manager.RenewBefore != 14*24*time.Hour {
		t.Fatalf("ACME manager email/renewal = %q/%s", manager.Email, manager.RenewBefore)
	}
	if manager.Client == nil || manager.Client.DirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Fatalf("ACME manager directory = %+v, want Let's Encrypt staging", manager.Client)
	}
	app.installCustomDomainACMEManager(manager)
	if app.currentCustomDomainACMEManager() != manager {
		t.Fatal("ACME manager replacement was not published")
	}
}

func TestCustomDomainTLSAndHostnameHelpers(t *testing.T) {
	for _, test := range []struct {
		host, want string
	}{
		{"blog.example.org:8443", "blog.example.org"},
		{"BLOG.EXAMPLE.ORG.", "blog.example.org"},
	} {
		if got := customDomainHost(test.host); got != test.want {
			t.Errorf("customDomainHost(%q) = %q, want %q", test.host, got, test.want)
		}
	}
	if !containsProtocol([]string{"h2", "acme-tls/1"}, "acme-tls/1") || containsProtocol([]string{"h2"}, "acme-tls/1") {
		t.Fatal("ALPN protocol matching returned an incorrect result")
	}
	for _, test := range []struct {
		host string
		port int
		want string
	}{
		{"example.org", 443, "example.org"},
		{"example.org:8080", 8443, "example.org:8443"},
		{"[2001:db8::1]:80", 443, "[2001:db8::1]"},
	} {
		if got := httpsRedirectHost(test.host, test.port); got != test.want {
			t.Errorf("httpsRedirectHost(%q, %d) = %q, want %q", test.host, test.port, got, test.want)
		}
	}
}

func TestCustomDomainMiddlewareRecognizesResolvedPrimaryHost(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com")
	cfg := config.Default()
	cfg.Server.FQDN = "stale.example.test"
	app := &App{Config: cfg}
	request := httptest.NewRequest(http.MethodGet, "http://public.example.com/groups", nil)
	request.RemoteAddr = "198.51.100.25:49152"
	called := false
	response := httptest.NewRecorder()
	app.customDomainMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("primary public host was treated as a custom domain: called=%t status=%d body=%q", called, response.Code, response.Body.String())
	}
}

func TestTrustedProxyHeaderGate(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TrustedProxies.Additional = []string{"203.0.113.8", "198.51.100.0/24"}
	app := &App{Config: cfg}
	app.refreshTrustedProxyNetworks(context.Background())
	for _, test := range []struct {
		peer string
		want bool
	}{
		{"10.1.2.3:1234", true},
		{"203.0.113.8:1234", true},
		{"198.51.100.23:1234", true},
		{"192.0.2.1:1234", false},
		{"invalid", false},
	} {
		request := negotiatedTestRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = test.peer
		if got := app.isTrustedPeer(request); got != test.want {
			t.Errorf("isTrustedPeer(%q) = %t, want %t", test.peer, got, test.want)
		}
	}
}

func TestEncryptedACMECacheLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-acme-cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	cache := encryptedACMECache{app: app}
	if _, err := cache.Get(ctx, "missing+cache-key"); err == nil {
		t.Fatal("missing ACME cache key was found")
	}
	want := []byte("encrypted account payload")
	if err := cache.Put(ctx, "account+key", want); err != nil {
		t.Fatal(err)
	}
	got, err := cache.Get(ctx, "account+key")
	if err != nil || string(got) != string(want) {
		t.Fatalf("ACME cache payload = %q, %v", got, err)
	}
	if err := cache.Delete(ctx, "account+key"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(ctx, "account+key"); err == nil {
		t.Fatal("deleted ACME cache key was found")
	}
}

func TestCloudflareTokenZoneAndTXTRecordLifecycle(t *testing.T) {
	var deleted bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization := r.Header.Get("Authorization")
		if authorization != "Bearer cf-token" && authorization != "Bearer inactive-token" {
			t.Errorf("Cloudflare authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user/tokens/verify":
			status := "active"
			if authorization == "Bearer inactive-token" {
				status = "inactive"
			}
			_, _ = fmt.Fprintf(w, `{"success":true,"result":{"status":%q}}`, status)
		case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.org":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone-id","name":"example.org","status":"active"}]}`))
		case r.URL.Path == "/zones/zone-id/dns_records" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"record-id"}}`))
		case r.URL.Path == "/zones/zone-id/dns_records/record-id" && r.Method == http.MethodDelete:
			deleted = true
			_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		case r.URL.Path == "/failure":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"denied"}]}`))
		default:
			t.Errorf("unexpected Cloudflare request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	app := &App{cloudflareAPIBaseURL: provider.URL}
	ctx := context.Background()
	if err := app.validateCloudflareToken(ctx, "cf-token"); err != nil {
		t.Fatal(err)
	}
	zone, err := app.cloudflareZone(ctx, "cf-token", "blog.example.org")
	if err != nil || zone.ID != "zone-id" {
		t.Fatalf("Cloudflare zone = %+v, %v", zone, err)
	}
	recordID, err := app.cloudflareCreateTXT(ctx, "cf-token", zone.ID, "_acme-challenge.blog.example.org", "challenge-value")
	if err != nil || recordID != "record-id" {
		t.Fatalf("Cloudflare TXT record = %q, %v", recordID, err)
	}
	app.cloudflareDeleteTXT(recordID, "cf-token", zone.ID)
	if !deleted {
		t.Fatal("Cloudflare TXT record was not deleted after issuance")
	}
	if err := app.cloudflareRequest(ctx, "cf-token", http.MethodGet, "/failure", nil, nil); err == nil {
		t.Fatal("Cloudflare API failure was accepted")
	}
	if err := app.validateCloudflareToken(ctx, "inactive-token"); err == nil {
		t.Fatal("inactive Cloudflare token was accepted")
	}
}

func TestCustomDomainCertificateRejectsMalformedStoredPEM(t *testing.T) {
	app := &App{installationKey: make([]byte, 32)}
	if _, err := app.customDomainCertificate(context.Background(), store.CustomDomain{SSLCertPEM: "not-base64", SSLKeyPEM: "not-base64"}); err == nil {
		t.Fatal("malformed encrypted certificate was accepted")
	}
}

func TestCustomDomainDNS01APIEncryptsProviderCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-dns01.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "dns01-owner", Email: "dns01@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "dns01-owner")
	if err != nil {
		t.Fatal(err)
	}
	domain, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "*.example.org", IsWildcard: true, VerificationToken: "verify"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.RecordCustomDomainCheck(ctx, domain.ID, true); err != nil {
		t.Fatal(err)
	}
	token := "usr_dns01-test-token-123456789"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "domain test", TokenHash: service.HashToken(token), TokenPrefix: "usr_", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	sessionToken := "dns01-session-token"
	csrfToken := signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), UserID: owner.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/tokens/verify" || r.Header.Get("Authorization") != "Bearer cf-test-token" {
			t.Errorf("Cloudflare validation request path=%s authorization=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
	}))
	defer provider.Close()
	key := make([]byte, 32)
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", key)
	app.cloudflareAPIBaseURL = provider.URL
	app.issueDNSDomainCert = func(_ context.Context, issued store.CustomDomain) error {
		if issued.SSLChallenge != "dns-01" || issued.SSLProvider != "cloudflare" || issued.SSLCredentials == "" {
			t.Errorf("DNS issuer received incomplete domain configuration: %+v", issued)
		}
		return nil
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/users/domains/%2A.example.org/ssl", strings.NewReader(`{"challenge":"dns-01","provider":"cloudflare","credentials":{"api_token":"cf-test-token"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("DNS-01 configuration status=%d body=%s", response.Code, response.Body.String())
	}
	stored, err := database.CustomDomainByID(ctx, domain.ID)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := decodeCredentialCiphertext(stored.SSLCredentials)
	if err != nil || string(ciphertext) == "cf-test-token" {
		t.Fatalf("provider token was not encrypted: %q (%v)", stored.SSLCredentials, err)
	}
	plaintext, err := service.DecryptSecret(key, ciphertext)
	if err != nil || !strings.Contains(string(plaintext), "cf-test-token") || stored.SSLChallenge != "dns-01" || stored.SSLProvider != "cloudflare" {
		t.Fatalf("stored provider configuration = %+v, decrypt error=%v", stored, err)
	}
}

func TestVerifyCustomDomainRecordsDNSResults(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-verification.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "dns-owner", Email: "dns-owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "dns-owner")
	if err != nil {
		t.Fatal(err)
	}
	domain, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "blog.example.com", VerificationToken: "verify-me"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.domainTXTLookup = func(_ context.Context, name string) ([]string, error) {
		if name != "_verify.blog.example.com" {
			t.Fatalf("TXT lookup name = %q", name)
		}
		return []string{"wrong-token", " verify-me "}, nil
	}
	if err := app.verifyCustomDomain(ctx, domain); err != nil {
		t.Fatalf("matching TXT token was rejected: %v", err)
	}
	verified, err := database.CustomDomainByID(ctx, domain.ID)
	if err != nil || verified.Status != "active" || verified.VerificationStatus != "verified" || verified.CheckCount != 1 {
		t.Fatalf("verified domain state = %+v, %v", verified, err)
	}
	app.domainTXTLookup = func(context.Context, string) ([]string, error) { return []string{"wrong"}, nil }
	if err := app.verifyCustomDomain(ctx, domain); err == nil || err.Error() != "TXT_RECORD_MISSING" {
		t.Fatalf("mismatched TXT token error = %v", err)
	}
	app.domainTXTLookup = func(context.Context, string) ([]string, error) { return nil, errors.New("resolver unavailable") }
	if err := app.verifyCustomDomain(ctx, domain); err == nil || !strings.HasPrefix(err.Error(), "DNS_LOOKUP_FAILED") {
		t.Fatalf("failed DNS lookup error = %v", err)
	}
	checked, err := database.CustomDomainByID(ctx, domain.ID)
	if err != nil || checked.CheckCount != 3 {
		t.Fatalf("verification check count = %+v, %v", checked, err)
	}
}

func TestCustomDomainMiddlewareRoutesPublicOwnerAndShowsPendingStatus(t *testing.T) {
	t.Setenv("DOMAIN", "service.example.net")
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-routing.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "domain-page-owner", Email: "domain-page@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "domain-page-owner")
	if err != nil {
		t.Fatal(err)
	}
	active, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "blog.example.net", VerificationToken: "verify"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.RecordCustomDomainCheck(ctx, active.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "pending.example.net", VerificationToken: "pending"}, "user", owner.ID); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.FQDN = "service.example.net"
	cfg.Server.HTTPSPort = 0
	cfg.Server.Features.CustomDomains.RequireSSL = false
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Host = "blog.example.net"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), owner.Username) {
		t.Fatalf("custom user route status=%d body=%s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Host = "pending.example.net"
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "pending") {
		t.Fatalf("pending domain response status=%d body=%s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Host = "unknown.example.net"
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown custom host returned %d", response.Code)
	}
	request = negotiatedTestRequest(http.MethodGet, "/server/healthz", nil)
	request.Host = "service.example.net"
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("main host was not passed through: %d", response.Code)
	}
	app.Config.Server.Features.CustomDomains.RequireSSL = true
	request = negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Host = "blog.example.net"
	request.RemoteAddr = "192.0.2.1:4567"
	request.Header.Set("X-Forwarded-Proto", "https")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect || !strings.HasPrefix(response.Header().Get("Location"), "https://blog.example.net/") {
		t.Fatalf("required TLS redirect = %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestCustomDomainUserAPIListCreateDNSAndDelete(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "domain-api-user", Email: "domain-api@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "domain-api-user")
	if err != nil {
		t.Fatal(err)
	}
	token := "usr_domain-api-test-token-123456789"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "domain test", TokenHash: service.HashToken(token), TokenPrefix: "usr_", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "domain-session-token", signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), UserID: owner.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/users/domains", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"count":0`) {
		t.Fatalf("domain collection GET status=%d body=%s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/users/domains", strings.NewReader(`{"domain":"blog.example.org"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "_verify.blog.example.org") {
		t.Fatalf("domain create status=%d body=%s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			Domain string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.Data.Domain != "blog.example.org" {
		t.Fatalf("created domain response = %+v, %v", created, err)
	}
	for _, endpoint := range []string{"/api/v1/users/domains/blog.example.org", "/api/v1/users/domains/blog.example.org/dns"} {
		request = negotiatedTestRequest(http.MethodGet, endpoint, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", endpoint, response.Code, response.Body.String())
		}
	}
	request = negotiatedTestRequest(http.MethodGet, "/users/domains/blog.example.org/delete", nil)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="confirm"`) || !strings.Contains(response.Body.String(), "blog.example.org") {
		t.Fatalf("domain delete confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	deleteCSRF := cookieNamed(t, response.Result().Cookies(), userCSRFCookie).Value
	request = negotiatedTestRequest(http.MethodPost, "/users/domains/blog.example.org/delete?confirm=blog.example.org", strings.NewReader("csrf_token="+deleteCSRF))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: deleteCSRF})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("domain delete accepted query-only confirmation: status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := database.CustomDomainByOwner(context.Background(), "user", owner.ID, "blog.example.org"); err != nil {
		t.Fatalf("domain was deleted with query-only confirmation: %v", err)
	}
	request = negotiatedTestRequest(http.MethodPost, "/users/domains/blog.example.org/delete", strings.NewReader("csrf_token="+deleteCSRF+"&confirm=blog.example.org"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: deleteCSRF})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/domains" {
		t.Fatalf("domain deletion form status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}
