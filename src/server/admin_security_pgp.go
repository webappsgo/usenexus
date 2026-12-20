package server

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	protonarmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type securityPGPAdminPageData struct {
	Base      string
	Status    string
	CSRF      string
	Admin     string
	Metadata  store.SecurityKeyMetadata
	Available bool
}

var securityPGPAdminTemplate = template.Must(template.New("security-pgp-admin").Parse(`<section class="section-card"><nav class="cluster" aria-label="Security administration"><a href="{{.Base}}/reports">Reports</a> · <a href="{{.Base}}/policy">Policy</a> · <a href="{{.Base}}/thanks">Acknowledgments</a> · <a href="{{.Base}}/keypair">Keypair</a></nav><h2>Project security keypair</h2><p>This key encrypts security reports stored by the service. The private key remains encrypted on disk.</p>{{if .Available}}<dl><dt>Fingerprint</dt><dd><code>{{.Metadata.Fingerprint}}</code></dd><dt>Created</dt><dd>{{.Metadata.CreatedAt}}</dd><dt>Expires</dt><dd>{{.Metadata.ExpiresAt}}</dd><dt>Last rotated</dt><dd>{{if .Metadata.LastRotatedAt}}{{.Metadata.LastRotatedAt}}{{else}}Never{{end}}</dd><dt>Status</dt><dd>{{if .Metadata.Revoked}}Revoked{{else}}Active{{end}}</dd></dl><p><a class="btn btn-secondary" href="{{.Base}}/keypair/public">Download public key</a> · <a href="/.well-known/pgp-key.asc">Public key URL</a></p><form method="post" action="{{.Base}}/keypair/publish"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Publish public key</button></form><form method="post" action="{{.Base}}/keypair/export"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Export private key</h3><label>Admin password <input class="input" type="password" name="password" autocomplete="current-password" required></label><label>Type EXPORT PGP KEY <input class="input" name="confirm" required></label><label>Reason <input class="input" name="reason" maxlength="500" required></label><button class="btn btn-secondary" type="submit">Download private key</button></form><form method="post" action="{{.Base}}/keypair/rotate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Admin password <input class="input" type="password" name="password" autocomplete="current-password" required></label><label>Type ROTATE PGP KEY <input class="input" name="confirm" required></label><label>Reason <input class="input" name="reason" maxlength="500" required></label><button class="btn btn-primary" type="submit">Rotate keypair</button></form><form method="post" action="{{.Base}}/keypair/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><p class="alert alert-warning">Deleting the key makes stored and in-flight PGP-encrypted reports unreadable.</p><label>Admin password <input class="input" type="password" name="password" autocomplete="current-password" required></label><label>Type DELETE PGP KEY <input class="input" name="confirm" required></label><label>Reason <input class="input" name="reason" maxlength="500" required></label><button class="btn btn-danger" type="submit">Delete keypair</button></form>{{else}}<p>No project keypair is configured.</p><form method="post" action="{{.Base}}/keypair/generate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-primary" type="submit">Generate keypair</button></form>{{end}}<form method="post" action="{{.Base}}/keypair/import" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Import private key</h3><label>Private key file <input class="input" type="file" name="key" accept=".asc,.pgp" required></label><label>Admin password <input class="input" type="password" name="password" autocomplete="current-password" required></label><label>Type IMPORT PGP KEY <input class="input" name="confirm" required></label><label>Reason <input class="input" name="reason" maxlength="500" required></label><label><input type="checkbox" name="identity_override" value="true"> Import despite an identity mismatch</label><button class="btn btn-secondary" type="submit">Import keypair</button></form></section>`))

func (a *App) adminSecurityPGPPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security"
	keyPath := filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc")
	if strings.HasSuffix(r.URL.Path, "/public") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, _, ok := a.currentAdmin(r); !ok {
			http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
			return
		}
		data, err := os.ReadFile(keyPath)
		if err != nil {
			if os.IsNotExist(err) {
				http.NotFound(w, r)
			} else {
				a.internalError(w, r, err)
			}
			return
		}
		if _, err := a.loadSecurityPGPPublicKey(); err != nil {
			a.internalError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pgp.pub.asc"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	metadata, err := a.Store.SecurityKeyMetadata(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	_, keyErr := os.Stat(keyPath)
	available := keyErr == nil && metadata.Fingerprint != "" && !metadata.Revoked
	if keyErr != nil && !os.IsNotExist(keyErr) {
		a.internalError(w, r, keyErr)
		return
	}
	csrf := ""
	csrf = a.adminCSRFCookie(w, r, session)
	data := securityPGPAdminPageData{Base: base, Status: r.URL.Query().Get("status"), CSRF: csrf, Admin: admin.Username, Metadata: metadata, Available: available}
	var body strings.Builder
	if err := securityPGPAdminTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := installationSecretRotationForm.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Security keypair", Message: data.Status, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminSecurityPGPAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(8 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if err := normalizeParsedForm(r, "password"); err != nil {
		http.Error(w, "Passwords must not begin or end with whitespace.", http.StatusUnprocessableEntity)
		return
	}
	if !a.validSessionCSRF(r, session) {
		a.securityPGPAudit(r, admin, "security.pgp_sensitive_action", r.FormValue("reason"), "failure")
		http.Error(w, "CSRF validation failed", http.StatusForbidden)
		return
	}
	action := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/server/"+a.configSnapshot().Server.AdminPath+"/security/keypair/"), "/")
	if action == "generate" {
		key, err := a.generateSecurityPGPKeypair()
		if err == nil {
			err = a.Store.SaveSecurityKeyMetadata(r.Context(), store.SecurityKeyMetadata{Fingerprint: key.Fingerprint, CreatedAt: key.CreatedAt, ExpiresAt: key.ExpiresAt})
		}
		if err != nil {
			a.securityPGPAudit(r, admin, "security.pgp_generate", "", "failure")
			if strings.Contains(err.Error(), "already exists") {
				http.Error(w, "A keypair already exists; use rotate.", http.StatusConflict)
				return
			}
			a.Logger.Error("security PGP key generation failed", "error", err)
			a.redirectSecurityPGP(w, r, "The keypair could not be generated.")
			return
		}
		a.securityPGPAudit(r, admin, "security.pgp_generate", "", "success")
		a.redirectSecurityPGP(w, r, "Keypair generated.")
		return
	}
	if action == "publish" {
		if err := a.publishSecurityPGPKey(r.Context()); err != nil {
			a.securityPGPAudit(r, admin, "security.pgp_publish", "", "failure")
			a.Logger.Error("security PGP key publication failed", "error", err)
			a.redirectSecurityPGP(w, r, "The public key could not be published to every configured keyserver.")
			return
		}
		a.securityPGPAudit(r, admin, "security.pgp_publish", "", "success")
		a.redirectSecurityPGP(w, r, "Public key published to configured keyservers.")
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("password")) {
		a.securityPGPAudit(r, admin, "security.pgp_sensitive_action", r.FormValue("reason"), "failure")
		a.redirectSecurityPGP(w, r, "Current password could not be verified.")
		return
	}
	confirmations := map[string]string{"rotate": "ROTATE PGP KEY", "export": "EXPORT PGP KEY", "import": "IMPORT PGP KEY", "delete": "DELETE PGP KEY"}
	expected, valid := confirmations[action]
	reason := strings.TrimSpace(r.FormValue("reason"))
	if !valid || r.FormValue("confirm") != expected || len(reason) < 3 || len(reason) > 500 {
		a.securityPGPAudit(r, admin, "security.pgp_sensitive_action", reason, "failure")
		a.redirectSecurityPGP(w, r, "Confirmation or reason was invalid.")
		return
	}
	var err error
	switch action {
	case "export":
		err = a.exportSecurityPGPPrivateKey(w, r)
	case "import":
		err = a.importSecurityPGPPrivateKey(r)
	case "delete":
		err = a.deleteSecurityPGPKeypair(r.Context())
	case "rotate":
		err = a.rotateSecurityPGPKeypair(r.Context())
	}
	if err != nil {
		a.securityPGPAudit(r, admin, "security.pgp_"+action, reason, "failure")
		a.Logger.Error("security PGP sensitive action failed", "action", action, "error", err)
		a.redirectSecurityPGP(w, r, "The keypair action could not be completed.")
		return
	}
	a.securityPGPAudit(r, admin, "security.pgp_"+action, reason, "success")
	if action != "export" {
		a.redirectSecurityPGP(w, r, "Keypair "+action+" completed.")
	}
}

func (a *App) publishSecurityPGPKey(ctx context.Context) error {
	keyservers := a.configSnapshot().Web.Security.Keyservers
	if len(keyservers) == 0 {
		return errors.New("no PGP keyservers are configured")
	}
	key, err := a.loadSecurityPGPPublicKey()
	if err != nil {
		return err
	}
	var publicKey bytes.Buffer
	if err := key.Serialize(&publicKey); err != nil {
		return fmt.Errorf("serialize PGP public key: %w", err)
	}
	for _, host := range keyservers {
		endpoint := "https://" + host + "/pks/add"
		form := url.Values{"keytext": {publicKey.String()}}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return fmt.Errorf("prepare keyserver request: %w", err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		transport := &http.Transport{Proxy: nil, DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			return webhookDialContext(dialCtx, network, address, false)
		}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true}
		client := &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(request)
		transport.CloseIdleConnections()
		if err != nil {
			return fmt.Errorf("publish PGP key to configured keyserver: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			return fmt.Errorf("configured PGP keyserver returned status %d", response.StatusCode)
		}
	}
	return nil
}

func (a *App) exportSecurityPGPPrivateKey(w http.ResponseWriter, r *http.Request) error {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(r.Context()); err != nil {
		return fmt.Errorf("recover security key rotation before export: %w", err)
	}
	entities, err := a.loadSecurityPGPPrivateKey()
	if err != nil || len(entities) != 1 {
		return errors.New("stored private key is unavailable")
	}
	entity := entities[0]
	var output bytes.Buffer
	writer, err := protonarmor.Encode(&output, openpgp.PrivateKeyType, nil)
	if err != nil {
		return err
	}
	if err := entity.SerializePrivateWithoutSigning(writer, &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(output.Bytes())
	return err
}

func (a *App) importSecurityPGPPrivateKey(r *http.Request) (resultErr error) {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(r.Context()); err != nil {
		return fmt.Errorf("recover security key rotation before import: %w", err)
	}
	file, _, err := r.FormFile("key")
	if err != nil {
		return errors.New("private key file is required")
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close uploaded PGP private key: %w", err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, 4<<20+1))
	if err != nil || len(data) > 4<<20 {
		return errors.New("private key file is invalid or too large")
	}
	block, err := protonarmor.Decode(bytes.NewReader(data))
	if err != nil || block.Type != openpgp.PrivateKeyType {
		return errors.New("uploaded file is not an armored private key")
	}
	entities, err := openpgp.ReadKeyRing(block.Body)
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return errors.New("uploaded private key is invalid")
	}
	entity := entities[0]
	if entity.PrivateKey.Encrypted {
		return errors.New("uploaded private key must be unlocked before import")
	}
	expectedEmail := strings.ReplaceAll(strings.TrimSpace(a.configSnapshot().Server.Contact.Security.Email), "{fqdn}", a.requestFQDN(r))
	identityMatches := false
	for _, identity := range entity.Identities {
		if strings.EqualFold(strings.TrimSpace(identity.UserId.Email), expectedEmail) {
			identityMatches = true
		}
	}
	if !identityMatches && r.FormValue("identity_override") != "true" {
		return errors.New("private key identity does not match the configured security contact")
	}
	publicBuffer := new(bytes.Buffer)
	publicWriter, err := protonarmor.Encode(publicBuffer, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := entity.Serialize(publicWriter); err != nil {
		_ = publicWriter.Close()
		return err
	}
	if err := publicWriter.Close(); err != nil {
		return err
	}
	privateBuffer := new(bytes.Buffer)
	privateWriter, err := protonarmor.Encode(privateBuffer, openpgp.PrivateKeyType, nil)
	if err != nil {
		return err
	}
	if err := entity.SerializePrivateWithoutSigning(privateWriter, &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		_ = privateWriter.Close()
		return err
	}
	if err := privateWriter.Close(); err != nil {
		return err
	}
	encryptedPrivate, err := a.encryptSecurityPGPPrivate(privateBuffer.Bytes())
	clear(privateBuffer.Bytes())
	if err != nil {
		return err
	}
	directory := a.securityPGPDirectory()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	publicPath := filepath.Join(directory, "pgp.pub.asc")
	privatePath := filepath.Join(directory, "pgp.priv.asc.enc")
	if _, err := os.Stat(privatePath); err == nil {
		return errors.New("an active private key exists; importing over it could make retained reports unreadable")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeSecurityPGPAtomic(publicPath, publicBuffer.Bytes(), 0644); err != nil {
		return err
	}
	if err := writeSecurityPGPAtomic(privatePath, encryptedPrivate, 0600); err != nil {
		return err
	}
	created := entity.PrimaryKey.CreationTime.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return a.Store.SaveSecurityKeyMetadata(r.Context(), store.SecurityKeyMetadata{Fingerprint: strings.ToUpper(fmt.Sprintf("%x", entity.PrimaryKey.Fingerprint)), CreatedAt: created, ExpiresAt: created.Add(securityPGPLifetime)})
}

func (a *App) deleteSecurityPGPKeypair(ctx context.Context) error {
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	if err := a.recoverSecurityPGPRotationLocked(ctx); err != nil {
		return fmt.Errorf("recover security key rotation before deletion: %w", err)
	}
	directory := a.securityPGPDirectory()
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc"} {
		path := filepath.Join(directory, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	metadata, err := a.Store.SecurityKeyMetadata(ctx)
	if err != nil {
		return err
	}
	metadata.Revoked = true
	return a.Store.SaveSecurityKeyMetadata(ctx, metadata)
}

func (a *App) securityPGPAudit(r *http.Request, admin store.Admin, event, reason, result string) {
	severity := "warn"
	if result == "success" {
		severity = "info"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "security", Severity: severity, Actor: audit.Actor{Type: "admin", ID: admin.ID}, Reason: strings.TrimSpace(reason), Result: result})
}

func (a *App) redirectSecurityPGP(w http.ResponseWriter, r *http.Request, message string) {
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/keypair?status="+urlQueryEscape(message), http.StatusSeeOther)
}
