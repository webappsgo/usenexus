package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

func TestSetupAPICompletesOrderedWizardAndInvalidatesSetupToken(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configPath, err := config.EnsureFile(filepath.Join(root, "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	const rawSetupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(rawSetupToken))
	digestText := hex.EncodeToString(digest[:])
	setupPath := filepath.Join(root, "setup-token-digest")
	if err := os.WriteFile(setupPath, []byte(digestText), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), digestText, setupPath, make([]byte, 32))
	app.ConfigPath = configPath
	handler := app.Handler()
	base := "/api/" + cfg.Server.APIVersion + "/server/" + cfg.Server.AdminPath + "/setup"

	call := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Host = "localhost"
		request.Header.Set("Authorization", "Bearer "+rawSetupToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	statusRequest := httptest.NewRequest(http.MethodGet, base, nil)
	statusRequest.Host = "localhost"
	statusRequest.Header.Set("Authorization", "Bearer "+rawSetupToken)
	statusRequest.Header.Set("Accept", "application/json")
	statusResponse := httptest.NewRecorder()
	handler.ServeHTTP(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK || !strings.Contains(statusResponse.Body.String(), `"step":1`) || !strings.Contains(statusResponse.Body.String(), `"name":"account","status":"pending"`) {
		t.Fatalf("initial setup status = %d %s", statusResponse.Code, statusResponse.Body.String())
	}
	if response := call(base+"/account", `{"username":"steward","email":"admin@example.test","password":"CorrectHorseBattery9","password_confirm":"CorrectHorseBattery9"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"step":2`) {
		t.Fatalf("account setup = %d %s", response.Code, response.Body.String())
	}
	tokenResponse := call(base+"/token", `{}`)
	if tokenResponse.Code != http.StatusCreated {
		t.Fatalf("API token setup = %d %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	var tokenEnvelope struct {
		Data struct {
			Token string `json:"token"`
			Step  int    `json:"step"`
		} `json:"data"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &tokenEnvelope); err != nil || tokenEnvelope.Data.Token == "" || tokenEnvelope.Data.Step != 3 {
		t.Fatalf("API token response = %+v, err=%v", tokenEnvelope.Data, err)
	}
	replacementResponse := call(base+"/token", `{}`)
	var replacementEnvelope struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(replacementResponse.Body.Bytes(), &replacementEnvelope); err != nil || replacementResponse.Code != http.StatusCreated || replacementEnvelope.Data.Token == "" || replacementEnvelope.Data.Token == tokenEnvelope.Data.Token {
		t.Fatalf("repeated API token step did not replace the unacknowledged token: status=%d data=%+v err=%v", replacementResponse.Code, replacementEnvelope.Data, err)
	}
	if _, err := database.AdminAPITokenByHash(ctx, service.HashToken(tokenEnvelope.Data.Token), time.Now()); err == nil {
		t.Fatal("replaced setup token remains valid")
	}
	if response := call(base+"/config", `{"app_name":"usenexus Test","fqdn":"localhost","mode":"production","timezone":"UTC"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"step":4`) {
		t.Fatalf("configuration setup = %d %s", response.Code, response.Body.String())
	}
	if response := call(base+"/security", `{"enable_totp":true}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"step":4`) {
		t.Fatalf("security setup = %d %s", response.Code, response.Body.String())
	}
	startResponse := call(base+"/totp/setup", ``)
	if startResponse.Code != http.StatusOK {
		t.Fatalf("TOTP setup start = %d %s", startResponse.Code, startResponse.Body.String())
	}
	var startEnvelope struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(startResponse.Body.Bytes(), &startEnvelope); err != nil || startEnvelope.Data.Secret == "" {
		t.Fatalf("TOTP setup response = %+v, err=%v", startEnvelope.Data, err)
	}
	code := setupTOTPCode(startEnvelope.Data.Secret, time.Now())
	verifyResponse := call(base+"/totp/verify", `{"code":"`+code+`"}`)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("TOTP verification = %d %s", verifyResponse.Code, verifyResponse.Body.String())
	}
	var verifyEnvelope struct {
		Data struct {
			AcknowledgementID string   `json:"acknowledgement_id"`
			RecoveryKeys      []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verifyResponse.Body.Bytes(), &verifyEnvelope); err != nil || verifyEnvelope.Data.AcknowledgementID == "" || len(verifyEnvelope.Data.RecoveryKeys) != 10 {
		t.Fatalf("TOTP verification response = %+v, err=%v", verifyEnvelope.Data, err)
	}
	ackBody := `{"acknowledgement_id":"` + verifyEnvelope.Data.AcknowledgementID + `","acknowledged":true}`
	if response := call(base+"/totp/recovery-keys/ack", ackBody); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"step":5`) {
		t.Fatalf("recovery key acknowledgment = %d %s", response.Code, response.Body.String())
	}
	admin, err := database.AdminByUsername(ctx, "steward")
	if err != nil || len(admin.TOTPSecret) == 0 {
		t.Fatalf("administrator TOTP was not activated: err=%v", err)
	}
	if response := call(base+"/services", `{"ssl_enabled":false,"users_enabled":false}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"step":6`) {
		t.Fatalf("services setup = %d %s", response.Code, response.Body.String())
	}
	completeRequest := httptest.NewRequest(http.MethodPost, base+"/complete", nil)
	completeRequest.Host = "localhost"
	completeRequest.Header.Set("Authorization", "Bearer "+rawSetupToken)
	completeResponse := httptest.NewRecorder()
	handler.ServeHTTP(completeResponse, completeRequest)
	if completeResponse.Code != http.StatusOK || app.SetupToken != "" {
		t.Fatalf("setup completion = %d %s; setup token remains %q", completeResponse.Code, completeResponse.Body.String(), app.SetupToken)
	}
	if _, err := os.Stat(setupPath); !os.IsNotExist(err) {
		t.Fatalf("setup token digest still exists: %v", err)
	}
	if app.validSetupCredential(rawSetupToken) {
		t.Fatal("completed setup token still validates")
	}
}

func setupTOTPCode(secret string, now time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		panic(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	position := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[position:position+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", value)
}

func TestSetupAPIRequiresBearerAndSequentialSteps(t *testing.T) {
	app := newPreferenceTestApp(t)
	const rawSetupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(rawSetupToken))
	app.SetupToken = hex.EncodeToString(digest[:])
	base := "/api/" + app.configSnapshot().Server.APIVersion + "/server/" + app.configSnapshot().Server.AdminPath + "/setup"
	for _, test := range []struct {
		name   string
		auth   string
		path   string
		status int
	}{
		{name: "missing bearer", path: base + "/account", status: http.StatusUnauthorized},
		{name: "wrong bearer", auth: "Bearer wrong", path: base + "/account", status: http.StatusUnauthorized},
		{name: "non-hex bearer", auth: "Bearer z123456789abcdef0123456789abcdef", path: base + "/account", status: http.StatusUnauthorized},
		{name: "body token is ignored", path: base + "/account?setup_token=0123456789abcdef0123456789abcdef", status: http.StatusUnauthorized},
		{name: "step skipped", auth: "Bearer " + rawSetupToken, path: base + "/token", status: http.StatusConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(`{}`))
			if test.auth != "" {
				request.Header.Set("Authorization", test.auth)
			}
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("setup request returned %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestSetupCredentialRecoveryRotatesPasswordAndProfileToken(t *testing.T) {
	ctx := context.Background()
	app := newPreferenceTestApp(t)
	oldPassword := "OldPassword123!"
	oldHash, err := service.HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "steward", Email: "steward@example.test", PasswordHash: oldHash}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.PrimaryAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldProfileToken := "adm_old-profile-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(oldProfileToken), TokenPrefix: oldProfileToken[:12], TokenLast4: oldProfileToken[len(oldProfileToken)-4:], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateSession(ctx, store.Session{AdminID: admin.ID, TokenHash: service.HashToken("recovery-session"), CSRFHash: service.HashToken("recovery-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const setupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(setupToken))
	setupDir := t.TempDir()
	setupPath := filepath.Join(setupDir, "setup_token.txt")
	if err := os.WriteFile(setupPath, []byte("recovery:credentials:"+hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetupTokenPath = setupPath
	app.SetupToken = hex.EncodeToString(digest[:])
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/recovery", strings.NewReader(`{"password":"NewPassword2026!"}`))
	request.Header.Set("Authorization", "Bearer "+setupToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("credential recovery returned %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !strings.HasPrefix(body.Data.Token, "adm_") {
		t.Fatalf("credential recovery token = %q, error = %v", body.Data.Token, err)
	}
	updated, err := app.Store.PrimaryAdmin(ctx)
	if err != nil || !service.VerifyPassword(updated.PasswordHash, "NewPassword2026!") || service.VerifyPassword(updated.PasswordHash, oldPassword) {
		t.Fatalf("primary password was not replaced: admin=%+v err=%v", updated, err)
	}
	if _, err := app.Store.AdminAPITokenByHash(ctx, service.HashToken(oldProfileToken), time.Now()); err == nil {
		t.Fatal("old profile token remained valid")
	}
	if _, err := app.Store.AdminAPITokenByHash(ctx, service.HashToken(body.Data.Token), time.Now()); err != nil {
		t.Fatalf("new profile token was not stored: %v", err)
	}
	sessions, err := app.Store.AdminSessionsForAdmin(ctx, admin.ID, time.Now())
	if err != nil || len(sessions) != 0 {
		t.Fatalf("administrator sessions remain after recovery: %d, %v", len(sessions), err)
	}
	if _, err := os.Stat(setupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery marker remains after completion: %v", err)
	}
}

func TestSetupAPIReportsEachStepAndPendingTokenAcknowledgement(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	if err := app.saveSetupProgress(context.Background(), setupProgress{Step: 3, AdminID: "admin-1", AdminUsername: "steward", SetupTokenID: 7}); err != nil {
		t.Fatal(err)
	}
	path := "/api/" + app.configSnapshot().Server.APIVersion + "/server/" + app.configSnapshot().Server.AdminPath + "/setup"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.setupAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"token","status":"pending"`) || !strings.Contains(response.Body.String(), `"name":"config","status":"pending"`) {
		t.Fatalf("setup status omitted pending steps: %d %s", response.Code, response.Body.String())
	}
	progress := setupProgress{Step: 4, AdminID: "admin-1", AdminUsername: "steward", SetupTokenID: 7, TokenAck: true}
	if err := app.saveSetupProgress(context.Background(), progress); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.setupAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"token","status":"done"`) || !strings.Contains(response.Body.String(), `"name":"config","status":"done"`) {
		t.Fatalf("acknowledged setup status was not updated: %d %s", response.Code, response.Body.String())
	}
}

func TestSetupStepWritesCanBeRepeatedBeforeCompletion(t *testing.T) {
	app := newPreferenceTestApp(t)
	configPath, err := config.EnsureFile(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	progress := setupProgress{Step: 6, TokenAck: true}
	if err := app.saveSetupProgress(context.Background(), progress); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name  string
		input setupStepInput
	}{
		{name: "config", input: setupStepInput{AppName: "usenexus Recheck", FQDN: "localhost", Mode: "production", Timezone: "UTC"}},
		{name: "security", input: setupStepInput{}},
		{name: "services", input: setupStepInput{}},
	} {
		response, status, err := app.applySetupStep(context.Background(), progress, step.name, step.input)
		if err != nil || status != http.StatusOK || response.Step != 6 {
			t.Fatalf("repeat %s step returned status=%d response=%+v err=%v", step.name, status, response, err)
		}
		stored, err := app.loadSetupProgress(context.Background())
		if err != nil || stored.Step != 6 {
			t.Fatalf("repeat %s step changed setup progress: %+v err=%v", step.name, stored, err)
		}
	}
}

func TestSetupAPIHidesConfigurationStorageErrors(t *testing.T) {
	app := newPreferenceTestApp(t)
	const rawSetupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(rawSetupToken))
	app.SetupToken = hex.EncodeToString(digest[:])
	app.ConfigPath = filepath.Join(t.TempDir(), "private", "missing-config.yml")
	if err := app.saveSetupProgress(context.Background(), setupProgress{Step: 3}); err != nil {
		t.Fatal(err)
	}
	base := "/api/" + app.configSnapshot().Server.APIVersion + "/server/" + app.configSnapshot().Server.AdminPath + "/setup/config"
	request := httptest.NewRequest(http.MethodPost, base, strings.NewReader(`{"app_name":"usenexus","mode":"production","timezone":"UTC"}`))
	request.Header.Set("Authorization", "Bearer "+rawSetupToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("configuration storage failure returned %d, want 500: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), app.ConfigPath) || !strings.Contains(response.Body.String(), "The setup step could not be completed.") {
		t.Fatalf("configuration storage details were not hidden: %s", response.Body.String())
	}
}
