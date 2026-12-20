package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminSecurityPGPGeneratePageActionCreatesKeyOnlyOnce(t *testing.T) {
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(tempDir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{ID: "pgp-admin", Username: "pgp-admin", Email: "pgp@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "pgp-session", signedTestCSRF(t, database)
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Contact.Security.Email = "security@example.test"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = filepath.Join(tempDir, "server.yml")
	post := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/keypair/generate", strings.NewReader(url.Values{"csrf_token": {csrfToken}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	first := post()
	if first.Code != http.StatusSeeOther || !strings.Contains(first.Header().Get("Location"), "Keypair+generated") {
		t.Fatalf("keypair generation = %d %s %s", first.Code, first.Header().Get("Location"), first.Body.String())
	}
	if _, err := os.Stat(filepath.Join(tempDir, "security", "pgp.priv.asc.enc")); err != nil {
		t.Fatalf("encrypted private key was not written: %v", err)
	}
	second := post()
	if second.Code != http.StatusConflict {
		t.Fatalf("duplicate keypair generation = %d %s", second.Code, second.Body.String())
	}
}

func TestAdminSecurityPGPPageRendersSetupAndConfiguredStates(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	app.updateConfig(func(cfg *appConfig) { cfg.Server.Contact.Security.Email = "security@example.test" })
	admin := store.Admin{ID: "pgp-page-admin", Username: "pgp-page-admin", Email: "pgp-page@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "pgp-page-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/keypair", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	response := httptest.NewRecorder()
	app.adminSecurityPGPPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "No project keypair is configured") || !strings.Contains(response.Body.String(), "/keypair/generate") {
		t.Fatalf("unconfigured PGP admin page = %d: %s", response.Code, response.Body.String())
	}
	key, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.SaveSecurityKeyMetadata(context.Background(), store.SecurityKeyMetadata{Fingerprint: key.Fingerprint, CreatedAt: key.CreatedAt, ExpiresAt: key.ExpiresAt}); err != nil {
		t.Fatal(err)
	}
	configured := httptest.NewRecorder()
	app.adminSecurityPGPPage(configured, request)
	for _, required := range []string{key.Fingerprint, "/keypair/export", "/keypair/rotate", "/keypair/delete", "ROTATE PGP KEY"} {
		if configured.Code != http.StatusOK || !strings.Contains(configured.Body.String(), required) {
			t.Errorf("configured PGP admin page omitted %q (status %d)", required, configured.Code)
		}
	}
}

func TestSecurityPGPKeyGenerationProtectsPrivateKeyAndEncryptsReports(t *testing.T) {
	directory := t.TempDir()
	appConfig := config.Default()
	appConfig.Server.Branding.Title = "Acme Secure"
	appConfig.Server.Contact.Security.Email = "security@example.test"
	appConfig.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	app := &App{Config: appConfig, ConfigPath: filepath.Join(directory, "server.yml"), installationKey: make([]byte, 32)}
	key, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(key.Fingerprint) != 40 || !strings.Contains(string(key.Public), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("generated project public key is incomplete")
	}
	publicKey, err := app.loadSecurityPGPPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	identityFound := false
	for _, identity := range publicKey.Identities {
		if identity.UserId.Name == "Acme Secure Security" && identity.UserId.Email == "security@example.test" {
			identityFound = true
		}
	}
	if !identityFound {
		t.Fatalf("generated public key did not use the configured app identity: %#v", publicKey.Identities)
	}
	privatePath := filepath.Join(directory, "security", "pgp.priv.asc.enc")
	private, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	var envelope encryptedSecurityPGPPrivate
	if err := json.Unmarshal(private, &envelope); err != nil {
		t.Fatalf("generated private key envelope is invalid: %v", err)
	}
	if info.Mode().Perm() != 0600 || envelope.Version != securityPGPPrivateFormatVersion || envelope.KDF != securityPGPPrivateKDFVersion || envelope.MemoryKiB != securityPGPPrivateMemoryKiB || envelope.Iterations != securityPGPPrivateIterations || envelope.Parallelism != securityPGPPrivateParallelism {
		t.Fatalf("generated private key has unsafe permissions or KDF profile: mode=%o envelope=%+v", info.Mode().Perm(), envelope)
	}
	decodedPrivate, err := app.decryptSecurityPGPPrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(decodedPrivate), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Fatal("authenticated private key payload is not armored OpenPGP")
	}
	clear(decodedPrivate)
	wrongKeyApp := &App{Config: appConfig, ConfigPath: app.ConfigPath, installationKey: bytes.Repeat([]byte{1}, 32)}
	if _, err := wrongKeyApp.decryptSecurityPGPPrivate(private); err == nil {
		t.Fatal("private key envelope decrypted with a different installation secret")
	}
	invalidProfile := envelope
	invalidProfile.MemoryKiB = ^uint32(0)
	invalidProfileBytes, err := json.Marshal(invalidProfile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.decryptSecurityPGPPrivate(invalidProfileBytes); err == nil {
		t.Fatal("private key envelope accepted attacker-controlled Argon2 parameters")
	}
	tampered := bytes.Clone(private)
	if len(tampered) < 4 {
		t.Fatal("encrypted private key envelope is unexpectedly short")
	}
	tampered[len(tampered)-3] ^= 1
	if _, err := app.decryptSecurityPGPPrivate(tampered); err == nil {
		t.Fatal("tampered private key envelope authenticated")
	}
	plaintext := []byte("security report text")
	ciphertext, algorithm, err := app.encryptSecurityReportBody(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if algorithm != "pgp" {
		t.Fatalf("report encryption algorithm = %q, want pgp", algorithm)
	}
	decrypted, err := app.decryptSecurityReportBody(algorithm, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != string(plaintext) {
		t.Fatal("PGP report round-trip changed the plaintext")
	}
}

func TestSecurityReportUsesAESOnlyWhenProjectPGPKeyIsAbsent(t *testing.T) {
	key := make([]byte, 32)
	appConfig := config.Default()
	appConfig.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	app := &App{Config: appConfig, ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
	ciphertext, algorithm, err := app.encryptSecurityReportBody([]byte("report"))
	if err != nil {
		t.Fatal(err)
	}
	if algorithm != "aes-256-gcm" {
		t.Fatalf("fallback algorithm = %q, want aes-256-gcm", algorithm)
	}
	decrypted, err := app.decryptSecurityReportBody(algorithm, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != "report" {
		t.Fatal("AES fallback round-trip changed report data")
	}
}

func TestSecurityPGPRotationReencryptsReportsAndRetainsPreviousPrivateKey(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	setSecurityReportTestKey(app)
	app.updateConfig(func(cfg *appConfig) { cfg.Server.Contact.Security.Email = "security@example.test" })
	oldKey, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.SaveSecurityKeyMetadata(context.Background(), store.SecurityKeyMetadata{Fingerprint: oldKey.Fingerprint, CreatedAt: oldKey.CreatedAt, ExpiresAt: oldKey.ExpiresAt}); err != nil {
		t.Fatal(err)
	}
	trackingID, _, err := app.createSecurityReport(context.Background(), 1, securityReportSubmission{
		Name: "Researcher", Email: "researcher@example.test", Component: "web", Severity: "low",
		Summary: "rotation test", Steps: "reproduce", Impact: "impact", Agreement: true, CreditPreference: "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.rotateSecurityPGPKeypair(context.Background()); err != nil {
		t.Fatal(err)
	}
	metadata, err := app.Store.SecurityKeyMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Fingerprint == oldKey.Fingerprint || metadata.LastRotatedAt == nil {
		t.Fatalf("rotation metadata was not committed: %+v", metadata)
	}
	var body []byte
	if err := app.Store.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT body_enc FROM security_reports WHERE tracking_id = ? AND body_alg = ?`, trackingID, "pgp").Scan(&body)
	}); err != nil {
		t.Fatal(err)
	}
	plaintext, err := app.decryptSecurityReportBody("pgp", body)
	if err != nil {
		t.Fatalf("report was not readable with the rotated key: %v", err)
	}
	if !bytes.Contains(plaintext, []byte("rotation test")) {
		t.Fatalf("decrypted report does not contain its submitted summary: %s", plaintext)
	}
	clear(plaintext)
	oldPrivate := filepath.Join(app.securityPGPDirectory(), "pgp.priv.old.asc.enc")
	if _, err := os.Stat(oldPrivate); err != nil {
		t.Fatalf("previous encrypted private key was not retained: %v", err)
	}
	public, err := os.ReadFile(filepath.Join(app.securityPGPDirectory(), "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := securityPGPPublicFingerprint(public); err != nil {
		t.Fatalf("installed rotated public key is invalid: %v", err)
	}
}

func TestSecurityPGPRotationRollsBackAndRemovesStagedKeysOnReportFailure(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	setSecurityReportTestKey(app)
	app.Config.Server.Contact.Security.Email = "security@example.test"
	oldKey, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.SaveSecurityKeyMetadata(context.Background(), store.SecurityKeyMetadata{Fingerprint: oldKey.Fingerprint, CreatedAt: oldKey.CreatedAt, ExpiresAt: oldKey.ExpiresAt}); err != nil {
		t.Fatal(err)
	}
	trackingID, _, err := app.createSecurityReport(context.Background(), 1, securityReportSubmission{
		Name: "Researcher", Email: "researcher@example.test", Component: "web", Severity: "low",
		Summary: "rollback test", Steps: "reproduce", Impact: "impact", Agreement: true, CreditPreference: "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ? WHERE tracking_id = ?`, []byte("invalid encrypted body"), trackingID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.rotateSecurityPGPKeypair(context.Background()); err == nil {
		t.Fatal("rotation succeeded despite an undecryptable retained report")
	}
	metadata, err := app.Store.SecurityKeyMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Fingerprint != oldKey.Fingerprint || metadata.LastRotatedAt != nil {
		t.Fatalf("failed rotation changed active metadata: %+v", metadata)
	}
	for _, name := range []string{"pgp.pub.asc.new", "pgp.priv.asc.enc.new"} {
		if _, err := os.Stat(filepath.Join(app.securityPGPDirectory(), name)); !os.IsNotExist(err) {
			t.Errorf("failed rotation left staged key %s (stat error %v)", name, err)
		}
	}
	active, err := os.ReadFile(filepath.Join(app.securityPGPDirectory(), "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	activeFingerprint, err := securityPGPPublicFingerprint(active)
	if err != nil || activeFingerprint != oldKey.Fingerprint {
		t.Fatalf("failed rotation changed active public key: fingerprint=%q err=%v", activeFingerprint, err)
	}
}

func TestSecurityPGPRotationRecoveryUsesDatabaseFingerprintAsCommitMarker(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	app.updateConfig(func(cfg *appConfig) { cfg.Server.Contact.Security.Email = "security@example.test" })
	oldKey, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	oldMetadata := store.SecurityKeyMetadata{Fingerprint: oldKey.Fingerprint, CreatedAt: oldKey.CreatedAt, ExpiresAt: oldKey.ExpiresAt}
	if err := app.Store.SaveSecurityKeyMetadata(context.Background(), oldMetadata); err != nil {
		t.Fatal(err)
	}
	stage := func() securityPGPKeyInfo {
		t.Helper()
		key, err := app.generateSecurityPGPKeypairAt(
			filepath.Join(app.securityPGPDirectory(), "pgp.pub.asc.new"),
			filepath.Join(app.securityPGPDirectory(), "pgp.priv.asc.enc.new"),
		)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	recover := func() error {
		t.Helper()
		securityPGPKeyMu.Lock()
		defer securityPGPKeyMu.Unlock()
		return app.recoverSecurityPGPRotationLocked(context.Background())
	}
	staged := stage()
	if err := recover(); err != nil {
		t.Fatalf("recover uncommitted rotation: %v", err)
	}
	for _, name := range []string{"pgp.pub.asc.new", "pgp.priv.asc.enc.new"} {
		if _, err := os.Stat(filepath.Join(app.securityPGPDirectory(), name)); !os.IsNotExist(err) {
			t.Errorf("uncommitted rotation retained staged file %s (stat error %v)", name, err)
		}
	}
	active, err := os.ReadFile(filepath.Join(app.securityPGPDirectory(), "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	activeFingerprint, err := securityPGPPublicFingerprint(active)
	if err != nil || activeFingerprint != oldKey.Fingerprint {
		t.Fatalf("uncommitted rotation changed active key: fingerprint=%q err=%v", activeFingerprint, err)
	}
	staged = stage()
	rotatedAt := time.Now().UTC().Truncate(time.Second)
	if err := app.Store.SaveSecurityKeyMetadata(context.Background(), store.SecurityKeyMetadata{
		Fingerprint: staged.Fingerprint, CreatedAt: staged.CreatedAt, ExpiresAt: staged.ExpiresAt, LastRotatedAt: &rotatedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := recover(); err != nil {
		t.Fatalf("finish committed rotation recovery: %v", err)
	}
	active, err = os.ReadFile(filepath.Join(app.securityPGPDirectory(), "pgp.pub.asc"))
	if err != nil {
		t.Fatal(err)
	}
	activeFingerprint, err = securityPGPPublicFingerprint(active)
	if err != nil || activeFingerprint != staged.Fingerprint {
		t.Fatalf("committed rotation did not install key: fingerprint=%q err=%v", activeFingerprint, err)
	}
	if _, err := os.Stat(filepath.Join(app.securityPGPDirectory(), "pgp.priv.old.asc.enc")); err != nil {
		t.Fatalf("recovery did not retain old encrypted private key: %v", err)
	}
	if err := recover(); err != nil {
		t.Fatalf("repeated recovery after installation: %v", err)
	}
	metadata, err := app.Store.SecurityKeyMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Fingerprint != staged.Fingerprint || metadata.LastRotatedAt == nil || oldMetadata.Fingerprint == metadata.Fingerprint {
		t.Fatalf("recovered rotation metadata is inconsistent: %+v", metadata)
	}
}

func TestImportSecurityPGPPrivateKeyUsesVersionedEnvelope(t *testing.T) {
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	appConfig := config.Default()
	appConfig.Server.Contact.Security.Email = "security@example.test"
	installationKey := bytes.Repeat([]byte{7}, 32)
	source := &App{Config: appConfig, ConfigPath: filepath.Join(tempDir, "source", "server.yml"), installationKey: installationKey}
	if _, err := source.generateSecurityPGPKeypair(); err != nil {
		t.Fatal(err)
	}
	encryptedSource, err := os.ReadFile(filepath.Join(source.securityPGPDirectory(), "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	upload, err := source.decryptSecurityPGPPrivate(encryptedSource)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(upload)
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(tempDir, "database"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	target := &App{Config: appConfig, Store: database, ConfigPath: filepath.Join(tempDir, "target", "server.yml"), installationKey: installationKey}
	var requestBody bytes.Buffer
	form := multipart.NewWriter(&requestBody)
	keyPart, err := form.CreateFormFile("key", "pgp.priv.asc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyPart.Write(upload); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/import", &requestBody)
	request.Header.Set("Content-Type", form.FormDataContentType())
	if err := target.importSecurityPGPPrivateKey(request); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(target.securityPGPDirectory(), "pgp.priv.asc.enc"))
	if err != nil {
		t.Fatal(err)
	}
	var envelope encryptedSecurityPGPPrivate
	if err := json.Unmarshal(stored, &envelope); err != nil || envelope.KDF != securityPGPPrivateKDFVersion {
		t.Fatalf("import did not store a versioned encrypted key: kdf=%q err=%v", envelope.KDF, err)
	}
	if _, err := target.loadSecurityPGPPrivateKey(); err != nil {
		t.Fatalf("imported private key could not be loaded: %v", err)
	}
}

func TestServeSecurityPGPKeyExposesOnlyValidatedPublicKey(t *testing.T) {
	directory := t.TempDir()
	appConfig := config.Default()
	appConfig.Server.Contact.Security.Email = "security@example.test"
	app := &App{Config: appConfig, ConfigPath: filepath.Join(directory, "server.yml"), installationKey: make([]byte, 32)}
	key, err := app.generateSecurityPGPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		request := httptest.NewRequest(method, "/.well-known/pgp-key.asc", nil)
		response := httptest.NewRecorder()
		app.serveSecurityPGPKey(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/pgp-keys; charset=utf-8" || response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Fatalf("%s public key response = %d %#v", method, response.Code, response.Header())
		}
		if method == http.MethodGet && response.Body.String() != string(key.Public) {
			t.Fatal("public key endpoint returned different key material")
		}
		if method == http.MethodHead && response.Body.Len() != 0 {
			t.Fatal("HEAD public key response included a body")
		}
	}
	post := httptest.NewRecorder()
	app.serveSecurityPGPKey(post, httptest.NewRequest(http.MethodPost, "/.well-known/pgp-key.asc", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST public key response = %d, Allow %q", post.Code, post.Header().Get("Allow"))
	}
}
