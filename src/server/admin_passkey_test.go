package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestWebAuthnTrustsOnlyHTTPSOrLoopbackOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "auth.example.com")
	app := &App{Config: config.Default()}
	for _, test := range []struct {
		name      string
		url       string
		wantError bool
	}{
		{name: "remote HTTP", url: "http://example.test", wantError: true},
		{name: "localhost HTTP", url: "http://localhost:8080"},
		{name: "loopback IP HTTP", url: "http://127.0.0.1:8080", wantError: true},
		{name: "remote HTTPS", url: "https://auth.example.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", test.url, nil)
			if strings.HasPrefix(test.url, "https://") {
				req.TLS = &tls.ConnectionState{}
			}
			instance, rpID, origin, err := app.webAuthnForRequest(req)
			if test.wantError {
				if err == nil || instance != nil {
					t.Fatalf("untrusted origin produced WebAuthn configuration: %v", err)
				}
				return
			}
			if err != nil || instance == nil || rpID != req.URL.Hostname() || origin != test.url {
				t.Fatalf("trusted origin result = (%v, %q, %q, %v)", instance, rpID, origin, err)
			}
		})
	}
}

func TestWebAuthnUserHandlesAreStableAndAccountScoped(t *testing.T) {
	app := &App{installationKey: []byte("0123456789abcdef0123456789abcdef")}
	adminHandle := app.webAuthnUserHandle("admin", "42")
	if string(adminHandle) != string(app.webAuthnUserHandle("admin", "42")) {
		t.Fatal("same account received different WebAuthn handles")
	}
	if string(adminHandle) == string(app.webAuthnUserHandle("user", "42")) || string(adminHandle) == string(app.webAuthnUserHandle("admin", "43")) {
		t.Fatal("different accounts received the same WebAuthn handle")
	}
	admin := adminWebAuthnUser{admin: store.Admin{Username: "root-admin"}, userHandle: adminHandle}
	if admin.WebAuthnName() != "root-admin" || admin.WebAuthnDisplayName() != "root-admin" || len(admin.WebAuthnCredentials()) != 0 {
		t.Fatal("admin WebAuthn identity did not expose its configured metadata")
	}
	user := regularWebAuthnUser{account: store.User{Username: "member", DisplayName: "Member"}, userHandle: adminHandle}
	if user.WebAuthnName() != "member" || user.WebAuthnDisplayName() != "Member" || len(user.WebAuthnCredentials()) != 0 {
		t.Fatal("regular user WebAuthn identity did not expose its configured metadata")
	}
}

func TestAdminWebAuthnUserLoadsOnlyMatchingRPIDCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, store.Admin{Username: "passkey-admin", Email: "passkey-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "passkey-admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []store.PasskeyRecord{
		{ID: "credential-current", Name: "Current", PublicKey: "cHVibGlj", CredentialData: []byte(`{}`), RPID: "auth.example.test", CreatedAt: time.Now().Unix()},
		{ID: "credential-other", Name: "Other RP", PublicKey: "cHVibGlj", CredentialData: []byte(`{}`), RPID: "other.example.test", CreatedAt: time.Now().Unix()},
	} {
		if err := database.CreateAdminPasskey(ctx, admin.ID, record); err != nil {
			t.Fatal(err)
		}
	}
	app := &App{Store: database, installationKey: []byte("0123456789abcdef0123456789abcdef")}
	user, err := app.adminWebAuthnUser(ctx, admin, "auth.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if user.WebAuthnName() != admin.Username || len(user.WebAuthnCredentials()) != 1 {
		t.Fatalf("RP-bound admin credentials = %+v", user.WebAuthnCredentials())
	}
	if _, err := app.adminWebAuthnUser(ctx, store.Admin{ID: "invalid"}, "auth.example.test"); err == nil {
		t.Fatal("invalid administrator ID unexpectedly loaded passkeys")
	}
}

func TestStorePendingPasskeyPrunesExpiredEntries(t *testing.T) {
	app := &App{pendingPasskeys: make(map[string]pendingPasskey)}
	app.pendingPasskeys["expired"] = pendingPasskey{ExpiresAt: time.Now().Add(-time.Minute)}
	app.storePendingPasskey("active", pendingPasskey{ExpiresAt: time.Now().Add(time.Minute)})
	if _, exists := app.pendingPasskeys["expired"]; exists {
		t.Fatal("expired passkey ceremony was retained")
	}
	if _, exists := app.pendingPasskeys["active"]; !exists {
		t.Fatal("new passkey ceremony was not stored")
	}
}

func TestAdminPasskeySetupAPIValidatesAndStoresBoundCeremony(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	passwordHash, err := service.HashPassword("CurrentAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(ctx, store.Admin{Username: "passkey-admin", Email: "passkey-admin@example.test", PasswordHash: passwordHash}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "passkey-admin")
	if err != nil {
		t.Fatal(err)
	}
	app := &App{Config: config.Default(), Store: database, installationKey: []byte("0123456789abcdef0123456789abcdef"), pendingPasskeys: make(map[string]pendingPasskey)}
	for _, test := range []struct {
		name       string
		url        string
		body       string
		wantStatus int
	}{
		{name: "invalid password", url: "http://localhost", body: `{"password":"wrong","name":"Laptop"}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "empty name", url: "http://localhost", body: `{"password":"CurrentAdminPassword123","name":" "}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "untrusted origin", url: "http://example.test", body: `{"password":"CurrentAdminPassword123","name":"Laptop"}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "valid setup", url: "http://localhost", body: `{"password":"CurrentAdminPassword123","name":"Laptop"}`, wantStatus: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.url, strings.NewReader(test.body))
			response := httptest.NewRecorder()
			app.adminPasskeySetupAPI(response, request, admin)
			if response.Code != test.wantStatus {
				t.Fatalf("setup status = %d, body=%s", response.Code, response.Body.String())
			}
			if test.wantStatus == http.StatusOK {
				var result struct {
					Data struct {
						CeremonyID string `json:"ceremony_id"`
					} `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data.CeremonyID == "" {
					t.Fatalf("setup response missing ceremony ID: %s, %v", response.Body.String(), err)
				}
				if len(app.pendingPasskeys) != 1 {
					t.Fatalf("pending ceremony count = %d", len(app.pendingPasskeys))
				}
			}
		})
	}
}

func TestAdminPasskeyAPIsRejectMalformedAndExpiredRequests(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := &App{Config: config.Default(), Store: database, pendingPasskeys: make(map[string]pendingPasskey)}
	admin := store.Admin{ID: "1", Username: "passkey-admin"}
	tests := []struct {
		name       string
		handler    func(http.ResponseWriter, *http.Request)
		method     string
		body       string
		wantStatus int
	}{
		{name: "register malformed", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRegisterAPI(w, r, admin) }, method: http.MethodPost, body: `{`, wantStatus: http.StatusBadRequest},
		{name: "register missing ceremony", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRegisterAPI(w, r, admin) }, method: http.MethodPost, body: `{"ceremony_id":"missing","credential":{}}`, wantStatus: http.StatusGone},
		{name: "rename malformed", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRenameAPI(w, r, admin, "missing") }, method: http.MethodPatch, body: `{`, wantStatus: http.StatusBadRequest},
		{name: "rename invalid", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRenameAPI(w, r, admin, "missing") }, method: http.MethodPatch, body: `{"name":" "}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "rename absent", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRenameAPI(w, r, admin, "missing") }, method: http.MethodPatch, body: `{"name":"Laptop"}`, wantStatus: http.StatusNotFound},
		{name: "revoke absent", handler: func(w http.ResponseWriter, r *http.Request) { app.adminPasskeyRevokeAPI(w, r, admin, "missing") }, method: http.MethodDelete, wantStatus: http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "https://auth.example.test/passkey", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("response status = %d, body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestAcknowledgeAdminPasskeyConsumesOnlyUnexpiredAcknowledgement(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, store.Admin{Username: "passkey-admin", Email: "passkey-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "passkey-admin")
	if err != nil {
		t.Fatal(err)
	}
	app := &App{Store: database, pendingPasskeys: make(map[string]pendingPasskey)}
	if acknowledged, err := app.acknowledgeAdminPasskey(ctx, admin.ID); err != nil || acknowledged {
		t.Fatalf("acknowledgement without credential returned %v, %v", acknowledged, err)
	}
	ackKey := "acknowledgement"
	app.pendingPasskeys[ackKey] = pendingPasskey{AdminID: admin.ID, Purpose: "ack", ExpiresAt: time.Now().Add(-time.Minute)}
	if acknowledged, err := app.acknowledgeAdminPasskey(ctx, admin.ID); err == nil || acknowledged {
		t.Fatalf("expired acknowledgement returned %v, %v", acknowledged, err)
	}
	if _, exists := app.pendingPasskeys[ackKey]; exists {
		t.Fatal("expired acknowledgement was retained")
	}
	credential, err := json.Marshal(webauthn.Credential{ID: []byte("credential-id"), PublicKey: []byte("public-key"), Authenticator: webauthn.Authenticator{AAGUID: []byte{1, 2, 3}, SignCount: 1}})
	if err != nil {
		t.Fatal(err)
	}
	recoveryKeys := []string{"key-1", "key-2", "key-3", "key-4", "key-5", "key-6", "key-7", "key-8", "key-9", "key-10"}
	app.pendingPasskeys[ackKey] = pendingPasskey{AdminID: admin.ID, Purpose: "ack", Name: "Laptop", Origin: "https://auth.example.test", Credential: credential, RecoveryKeys: recoveryKeys, ExpiresAt: time.Now().Add(time.Minute)}
	if acknowledged, err := app.acknowledgeAdminPasskey(ctx, admin.ID); err != nil || !acknowledged {
		t.Fatalf("valid acknowledgement returned %v, %v", acknowledged, err)
	}
	if _, exists := app.pendingPasskeys[ackKey]; exists {
		t.Fatal("acknowledged ceremony was retained")
	}
	credentials, err := database.AdminPasskeys(ctx, admin.ID)
	if err != nil || len(credentials) != 1 || credentials[0].Name != "Laptop" {
		t.Fatalf("acknowledged passkey was not activated: %+v, %v", credentials, err)
	}
}
