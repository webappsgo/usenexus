package server

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/supatype/saml"
	"github.com/supatype/saml/samlsp"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type samlLogoutTransaction struct {
	RequestID string
	Expires   time.Time
}

var errSAMLExternalIDUnavailable = errors.New("SAML stable external ID is unavailable")

func (a *App) samlLogin(w http.ResponseWriter, r *http.Request) {
	cfg := a.configSnapshot().Server.Auth.SAML
	provider, ok := findSAML(cfg.Providers, chi.URLParam(r, "provider"))
	if !cfg.Enabled || !ok || !provider.Enabled {
		http.NotFound(w, r)
		return
	}
	middleware, err := a.samlMiddleware(r.Context(), provider)
	if err != nil {
		http.Error(w, "SAML provider is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/acs") {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		middleware.ServeACS(w, r)
		return
	}
	middleware.HandleStartAuthFlow(w, r)
}

func (a *App) samlSLO(w http.ResponseWriter, r *http.Request) {
	settings := a.configSnapshot().Server.Auth.SAML
	provider, ok := findSAML(settings.Providers, chi.URLParam(r, "provider"))
	if !settings.Enabled || !ok || !provider.Enabled || !provider.SLOEnabled {
		http.NotFound(w, r)
		return
	}
	var accountType, accountID string
	if session, admin, authenticated := a.currentAdmin(r); authenticated {
		accountType, accountID = "admin", session.AdminID
		_ = admin
	}
	if accountType == "" {
		if session, user, authenticated := a.currentUser(r); authenticated {
			accountType, accountID = "user", user.ID
			_ = session
		}
	}
	if accountType == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	identity, err := a.Store.ExternalIdentityForAccount(r.Context(), "saml:"+provider.Name, accountType, accountID)
	if err != nil {
		http.Error(w, "No SAML identity is linked to this session.", http.StatusBadRequest)
		return
	}
	middleware, err := a.samlMiddleware(r.Context(), provider)
	if err != nil {
		http.Error(w, "SAML provider is unavailable.", http.StatusServiceUnavailable)
		return
	}
	state, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	request, err := middleware.ServiceProvider.MakeLogoutRequest(provider.IDPSLOURL, identity.ExternalID)
	if err != nil {
		http.Error(w, "SAML logout is unavailable.", http.StatusBadGateway)
		return
	}
	redirect := request.Redirect(state)
	a.externalAuthMu.Lock()
	for key, transaction := range a.samlLogoutPending {
		if time.Now().After(transaction.Expires) {
			delete(a.samlLogoutPending, key)
		}
	}
	a.samlLogoutPending[service.HashToken(state)] = samlLogoutTransaction{RequestID: request.ID, Expires: time.Now().Add(5 * time.Minute)}
	a.externalAuthMu.Unlock()
	if accountType == "admin" {
		_ = a.Store.DeleteSession(r.Context(), sessionTokenHash(r, a.adminSessionCookieName()))
		a.clearSessionCookies(w, r)
	} else {
		_ = a.Store.DeleteUserSession(r.Context(), accountID, sessionTokenHash(r, a.userSessionCookieName()))
		a.clearUserCookies(w, r)
	}
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (a *App) samlSLOCallback(w http.ResponseWriter, r *http.Request) {
	settings := a.configSnapshot().Server.Auth.SAML
	provider, ok := findSAML(settings.Providers, chi.URLParam(r, "provider"))
	if !settings.Enabled || !ok || !provider.Enabled || !provider.SLOEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 1<<20); err != nil {
			http.Error(w, "Invalid SAML logout response.", http.StatusBadRequest)
			return
		}
	}
	if r.FormValue("SAMLRequest") != "" {
		a.recordAudit(r, audit.Entry{Event: "saml.logout_failed", Category: "authentication", Severity: "warn", Result: "failure"})
		http.Error(w, "IdP initiated SAML logout is unavailable.", http.StatusNotImplemented)
		return
	}
	state := r.FormValue("RelayState")
	key := service.HashToken(state)
	a.externalAuthMu.Lock()
	transaction, exists := a.samlLogoutPending[key]
	if exists {
		delete(a.samlLogoutPending, key)
	}
	a.externalAuthMu.Unlock()
	if !exists || time.Now().After(transaction.Expires) {
		http.Error(w, "Invalid or expired SAML logout response.", http.StatusBadRequest)
		return
	}
	middleware, err := a.samlMiddleware(r.Context(), provider)
	if err != nil {
		http.Error(w, "SAML provider is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := middleware.ServiceProvider.ValidateLogoutResponseRequest(r); err != nil {
		a.recordAudit(r, audit.Entry{Event: "saml.logout_failed", Category: "authentication", Severity: "warn", Result: "failure"})
		http.Error(w, "Invalid SAML logout response.", http.StatusBadRequest)
		return
	}
	encoded := r.FormValue("SAMLResponse")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		http.Error(w, "Invalid SAML logout response.", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet {
		reader := flate.NewReader(bytes.NewReader(raw))
		raw, err = io.ReadAll(io.LimitReader(reader, 1<<20))
		_ = reader.Close()
		if err != nil {
			http.Error(w, "Invalid SAML logout response.", http.StatusBadRequest)
			return
		}
	}
	var response saml.LogoutResponse
	if err := xml.Unmarshal(raw, &response); err != nil || response.InResponseTo != transaction.RequestID {
		http.Error(w, "Invalid SAML logout response.", http.StatusBadRequest)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "saml.logout", Category: "authentication", Severity: "info", Result: "success"})
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func sessionTokenHash(r *http.Request, cookieName string) string {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return service.HashToken(cookie.Value)
}

func (a *App) samlMiddleware(ctx context.Context, provider config.SAMLProvider) (*samlsp.Middleware, error) {
	var keyPEM, certPEM []byte
	if provider.SPPrivateKeyPEM != "" {
		keyPEM = []byte(provider.SPPrivateKeyPEM)
	}
	if provider.SPCertificatePEM != "" {
		certPEM = []byte(provider.SPCertificatePEM)
	}
	if len(keyPEM) == 0 && provider.SPKeyPath != "" {
		var err error
		keyPEM, err = os.ReadFile(provider.SPKeyPath)
		if err != nil {
			return nil, err
		}
	}
	if len(certPEM) == 0 && provider.SPCertPath != "" {
		var err error
		certPEM, err = os.ReadFile(provider.SPCertPath)
		if err != nil {
			return nil, err
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("invalid service-provider certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	var idp *saml.EntityDescriptor
	if provider.IDPMetadataXML != "" {
		idp, err = samlsp.ParseMetadata([]byte(provider.IDPMetadataXML))
	} else {
		metadataURL, e := url.Parse(provider.IDPMetadataURL)
		if e != nil {
			return nil, e
		}
		fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		idp, err = samlsp.FetchMetadata(fetchCtx, http.DefaultClient, *metadataURL)
	}
	if err != nil {
		return nil, err
	}
	acs, err := url.Parse(provider.ACSURL)
	if err != nil {
		return nil, err
	}
	metadataURL, err := url.Parse(strings.TrimSuffix(provider.ACSURL, "/acs") + "/metadata")
	if err != nil {
		return nil, err
	}
	root := *acs
	root.Path = ""
	root.RawPath = ""
	root.RawQuery = ""
	root.Fragment = ""
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported service-provider private key")
	}
	middleware, err := samlsp.New(samlsp.Options{URL: root, EntityID: provider.SPEntityID, Key: signer, Certificate: cert, IDPMetadata: idp, SignRequest: provider.SignRequests, AllowIDPInitiated: provider.AllowIDPInitiated, CookieSameSite: http.SameSiteNoneMode, DefaultRedirectURI: "/server/auth/external/username"})
	if err != nil {
		return nil, err
	}
	middleware.ServiceProvider.AcsURL = *acs
	middleware.ServiceProvider.MetadataURL = *metadataURL
	middleware.Session = samlExternalSession{app: a, provider: provider}
	middleware.OnError = func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, errExternalLoginRedirected) {
			return
		}
		a.recordAuthentication("saml", "failed")
		entry := audit.Entry{Event: "saml.login_failed", Category: "authentication", Severity: "warn", Result: "failure"}
		if errors.Is(err, errSAMLExternalIDUnavailable) {
			entry.Details = map[string]any{"reason": "external_id_unavailable"}
		}
		a.recordAudit(r, entry)
		if errors.Is(err, errExternalAdminGroupRevoked) {
			http.Error(w, "This account is not authorized.", http.StatusForbidden)
			return
		}
		http.Error(w, "SAML authentication failed.", http.StatusUnauthorized)
	}
	return middleware, nil
}

type samlExternalSession struct {
	app      *App
	provider config.SAMLProvider
}

func (s samlExternalSession) CreateSession(w http.ResponseWriter, r *http.Request, assertion *saml.Assertion) error {
	attributes := map[string][]string{}
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			for _, value := range attribute.Values {
				attributes[attribute.Name] = append(attributes[attribute.Name], value.Value)
				if attribute.FriendlyName != "" {
					attributes[attribute.FriendlyName] = append(attributes[attribute.FriendlyName], value.Value)
				}
			}
		}
	}
	get := func(field string) string {
		name := s.provider.AttributeMapping[field]
		if name == "" {
			return ""
		}
		values := attributes[name]
		if len(values) > 0 {
			return values[0]
		}
		return ""
	}
	externalID, err := samlExternalIdentifier(s.provider, assertion, get)
	if err != nil {
		return err
	}
	identity := ldapIdentity{ExternalID: externalID, Username: get("username"), Email: get("email"), EmailVerified: parseExternalBool(get("email_verified")), DisplayName: get("name"), Groups: attributes[s.provider.AttributeMapping["groups"]]}
	return s.app.prepareExternalSession(w, r, "saml:"+s.provider.Name, identity, s.provider.AutoRegister, s.provider.AdminGroups)
}

func samlExternalIdentifier(provider config.SAMLProvider, assertion *saml.Assertion, mapped func(string) string) (string, error) {
	nameID, nameIDFormat := "", provider.NameIDFormat
	if assertion != nil && assertion.Subject != nil && assertion.Subject.NameID != nil {
		nameID = assertion.Subject.NameID.Value
		if assertion.Subject.NameID.Format != "" {
			nameIDFormat = assertion.Subject.NameID.Format
		}
	}
	format := strings.ToLower(nameIDFormat)
	if strings.Contains(format, "transient") || strings.Contains(format, "emailaddress") {
		nameID = mapped("external_id")
	} else if nameID == "" {
		nameID = mapped("external_id")
	}
	if strings.TrimSpace(nameID) == "" {
		return "", errSAMLExternalIDUnavailable
	}
	return strings.TrimSpace(nameID), nil
}

func (s samlExternalSession) DeleteSession(w http.ResponseWriter, r *http.Request) error { return nil }
func (s samlExternalSession) GetSession(r *http.Request) (samlsp.Session, error) {
	return nil, samlsp.ErrNoSession
}

func (a *App) prepareExternalSession(w http.ResponseWriter, r *http.Request, source string, identity ldapIdentity, autoRegister bool, adminGroups []string) error {
	linked, err := a.Store.ExternalIdentityByKey(r.Context(), source, identity.ExternalID)
	if err == nil {
		return a.completeLinkedExternalLogin(w, r, linked, identity, adminGroups)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !autoRegister {
		return errors.New("external identity requires provisioning")
	}
	accountType := "user"
	for _, group := range identity.Groups {
		for _, allowed := range adminGroups {
			if group == allowed {
				accountType = "admin"
			}
		}
	}
	if accountType == "user" && !a.configSnapshot().Users.Enabled {
		return errors.New("regular user accounts are disabled")
	}
	username := normalizeExternalCandidate(identity.Username, identity.Email, identity.ExternalID)
	available, err := a.externalUsernameAvailable(r.Context(), username, accountType)
	if err != nil {
		return err
	}
	if !available {
		username, err = suggestExternalUsername(username, accountType, func(candidate string) (bool, error) {
			return a.externalUsernameAvailable(r.Context(), candidate, accountType)
		})
		if err != nil {
			return err
		}
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	csrf, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	a.externalAuthMu.Lock()
	a.externalAuthPending[service.HashToken(token)] = externalAuthPending{Provider: source, ExternalID: identity.ExternalID, Username: username, Email: identity.Email, EmailVerified: identity.EmailVerified, DisplayName: identity.DisplayName, AccountType: accountType, Groups: identity.Groups, CSRF: service.HashToken(csrf), Expires: time.Now().Add(10 * time.Minute)}
	a.externalAuthMu.Unlock()
	a.setExternalCookie(w, r, "usenexus_external_auth", token, time.Now().Add(10*time.Minute))
	a.setExternalCookie(w, r, "usenexus_external_csrf", csrf, time.Now().Add(10*time.Minute))
	return nil
}
