package server

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminAuthProviderAPICRUDAndSecretRedaction(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_auth-provider-test-token"
	app.Config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	tests := []struct {
		family, createBody, updateBody, secret string
	}{
		{"oidc", `{"name":"corp","issuer":"https://id.example.test","client_id":"client","client_secret":"oidc-secret","pkce":true,"use_state":true,"use_nonce":true}`, `{"name":"corp","issuer":"https://id.example.test","client_id":"client-updated","pkce":true,"use_state":true,"use_nonce":true}`, "oidc-secret"},
		{"ldap", `{"name":"corp","server":"ldap://localhost:389","base_dn":"dc=example,dc=test","bind_dn":"cn=reader,dc=example,dc=test","bind_password":"ldap-secret","user_filter":"(uid={username})","tls_mode":"none"}`, `{"name":"corp","server":"ldap://localhost:389","base_dn":"dc=example,dc=test","bind_dn":"cn=reader,dc=example,dc=test","user_filter":"(uid={username})","tls_mode":"none"}`, "ldap-secret"},
		{"saml", `{"name":"corp","idp_metadata_xml":"<EntityDescriptor/>","sp_entity_id":"https://app.example.test/entity","acs_url":"https://app.example.test/acs","auto_generate_cert":true}`, `{"name":"corp","idp_metadata_xml":"<EntityDescriptor/>","sp_entity_id":"https://app.example.test/entity","acs_url":"https://app.example.test/acs","auto_generate_cert":true}`, "PRIVATE KEY"},
	}
	for _, test := range tests {
		t.Run(test.family, func(t *testing.T) {
			base := "/api/v1/server/administration/security/auth/" + test.family + "/providers"
			created := call(http.MethodPost, base, test.createBody)
			if created.Code != http.StatusCreated {
				t.Fatalf("create returned %d: %s", created.Code, created.Body.String())
			}
			if strings.Contains(created.Body.String(), test.secret) {
				t.Fatalf("create response exposed provider credentials: %s", created.Body.String())
			}
			listed := call(http.MethodGet, base, "")
			if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"name":"corp"`) {
				t.Fatalf("list returned %d: %s", listed.Code, listed.Body.String())
			}
			item := call(http.MethodGet, base+"/corp", "")
			if item.Code != http.StatusOK || strings.Contains(item.Body.String(), test.secret) {
				t.Fatalf("get returned %d or exposed a credential: %s", item.Code, item.Body.String())
			}
			updated := call(http.MethodPatch, base+"/corp", test.updateBody)
			if updated.Code != http.StatusOK || strings.Contains(updated.Body.String(), test.secret) {
				t.Fatalf("update returned %d or exposed a credential: %s", updated.Code, updated.Body.String())
			}
			stored, ok := providerFromSettings(app.configSnapshot().Server.Auth, test.family, "corp")
			if !ok {
				t.Fatal("provider disappeared after update")
			}
			var secret string
			switch p := stored.(type) {
			case config.OIDCProvider:
				secret = p.ClientSecret
			case config.LDAPProvider:
				secret = p.BindPassword
			case config.SAMLProvider:
				secret = p.SPPrivateKeyPEM
			}
			if secret == "" {
				t.Fatal("blank credential on update did not preserve the existing secret")
			}
			deleted := call(http.MethodDelete, base+"/corp", "")
			if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted":"corp"`) {
				t.Fatalf("delete returned %d: %s", deleted.Code, deleted.Body.String())
			}
			missing := call(http.MethodGet, base+"/corp", "")
			if missing.Code != http.StatusNotFound {
				t.Fatalf("missing provider GET returned %d: %s", missing.Code, missing.Body.String())
			}
		})
	}
}

func TestAdminCanProvisionExternalIdentityLinks(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_external-identity-link-token"
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Auth.OIDC.Enabled = true
		cfg.Server.Auth.OIDC.Providers = []config.OIDCProvider{{Name: "corp", Enabled: true}}
	})
	if err := app.Store.CreateUser(t.Context(), store.User{Username: "linked-user", Email: "linked@example.test", Role: "user", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(t.Context(), store.Admin{Username: "linked-admin", Email: "linked-admin@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/security/auth/oidc/providers/corp/identities", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	linked := call(`{"account_type":"user","username":"linked-user","external_id":"oidc-subject-1"}`)
	if linked.Code != http.StatusCreated {
		t.Fatalf("user identity link returned %d: %s", linked.Code, linked.Body.String())
	}
	user, err := app.Store.UserByUsername(t.Context(), "linked-user")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := app.Store.ExternalIdentityByKey(t.Context(), "oidc:corp", "oidc-subject-1")
	if err != nil || identity.AccountType != "user" || identity.AccountID != user.ID {
		t.Fatalf("user identity link = %#v, %v", identity, err)
	}
	if duplicate := call(`{"account_type":"user","username":"linked-user","external_id":"oidc-subject-1"}`); duplicate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate identity link returned %d: %s", duplicate.Code, duplicate.Body.String())
	}
	if linkedAdmin := call(`{"account_type":"admin","username":"linked-admin","external_id":"oidc-admin-subject"}`); linkedAdmin.Code != http.StatusCreated {
		t.Fatalf("admin identity link returned %d: %s", linkedAdmin.Code, linkedAdmin.Body.String())
	}
	if invalid := call(`{"account_type":"user","username":"missing-user","external_id":"other-subject"}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown local account link returned %d: %s", invalid.Code, invalid.Body.String())
	}
}

func TestAdminAuthProviderAPIDecodingValidationAndMissingTest(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_auth-provider-negative-token"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	base := "/api/v1/server/administration/security/auth/oidc/providers"
	for _, body := range []string{"{", `{"name":"BAD NAME","issuer":"https://id.example.test","client_id":"id","client_secret":"secret","pkce":true,"use_state":true,"use_nonce":true}`, `{"name":"missing-secret","issuer":"https://id.example.test","client_id":"id","pkce":true,"use_state":true,"use_nonce":true}`} {
		response := call(http.MethodPost, base, body)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid provider body %q returned %d: %s", body, response.Code, response.Body.String())
		}
	}
	missingTest := call(http.MethodPost, base+"/absent/test", "")
	if missingTest.Code != http.StatusNotFound {
		t.Fatalf("missing provider test returned %d: %s", missingTest.Code, missingTest.Body.String())
	}
}

func TestSAMLProviderCertificateMetadataAndTargetValidation(t *testing.T) {
	settings := config.ExternalAuthConfig{SAML: config.SAMLConfig{Providers: []config.SAMLProvider{{Name: "corp", DisplayName: `Corp "Login"`, SPEntityID: `https://app.example.test/entity?a=1&b=2`, ACSURL: "https://app.example.test/acs", AutoGenerateCert: true, CertExpiryDays: 30}}}}
	if err := ensureSAMLProviderCertificate(&settings, "saml", "corp"); err != nil {
		t.Fatal(err)
	}
	provider := settings.SAML.Providers[0]
	if provider.SPPrivateKeyPEM == "" || provider.SPCertificatePEM == "" {
		t.Fatal("certificate generation did not produce a certificate and key")
	}
	block, _ := pem.Decode([]byte(provider.SPCertificatePEM))
	if block == nil {
		t.Fatal("generated certificate is not PEM encoded")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("generated certificate cannot be parsed: %v", err)
	}
	metadata := samlSPMetadata(provider)
	if !strings.Contains(metadata, "urn:oasis:names:tc:SAML:2.0:metadata") || !strings.Contains(metadata, `entityID="https://app.example.test/entity?a=1&amp;b=2"`) || !strings.Contains(metadata, "https://app.example.test/acs") {
		t.Fatalf("metadata omitted required fields or failed XML escaping: %s", metadata)
	}
	if fingerprint, expiry := samlCertificateSummary(settings.SAML.Providers, "corp"); len(fingerprint) != 64 || expiry == "" {
		t.Fatalf("certificate summary = fingerprint %q, expiry %q", fingerprint, expiry)
	}
	if err := ensureSAMLProviderCertificate(&settings, "saml", "corp"); err != nil || settings.SAML.Providers[0].SPPrivateKeyPEM != provider.SPPrivateKeyPEM {
		t.Fatalf("certificate generation was not idempotent: %v", err)
	}

	for _, raw := range []string{"http://example.test/issuer", "https:///missing-host"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateProviderTarget(t.Context(), u); err == nil {
			t.Errorf("unsafe target %q was accepted", raw)
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if !isLoopbackHost(host) {
			t.Errorf("loopback host %q was not recognized", host)
		}
	}
	if isLoopbackHost("example.test") {
		t.Fatal("public DNS name classified as loopback")
	}
}
