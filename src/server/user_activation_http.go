package server

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type userActivationCreateRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

type userActivationCreateResponse struct {
	ID            string  `json:"id"`
	Username      string  `json:"username"`
	Email         string  `json:"email"`
	Status        string  `json:"status"`
	ActivationURL *string `json:"activation_url"`
	Delivery      string  `json:"delivery"`
}

// adminCreateUserActivationAPI creates an account without setting its password.
func (a *App) adminCreateUserActivationAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if _, ok := a.adminAPIRequest(w, r, true); !ok {
		return
	}
	var input userActivationCreateRequest
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid user creation request is required.")
		return
	}
	input.Username = nameutil.Normalize(input.Username)
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	input.Role = strings.TrimSpace(input.Role)
	if input.Role == "" {
		input.Role = "user"
	}
	if !nameutil.ValidSlug(input.Username) || !validUserEmail(input.Email) || (input.Role != "admin" && input.Role != "moderator" && input.Role != "user") {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Provide a valid username, email address, and regular-user role.")
		return
	}
	settings := a.configSnapshot().Server
	domains := os.Getenv("DOMAIN")
	if !validActivationRequestHost(r, domains, settings.Mode) {
		writeAPIError(w, http.StatusBadRequest, "INVALID_HOST", "The request host is invalid.")
		return
	}
	publicOrigin := strings.TrimSpace(settings.PublicOrigin)
	origin, err := activationPublicOrigin(publicOrigin, domains, r, a.isTrustedPeer(r), settings.Mode)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "A public activation origin must be configured.")
		return
	}
	user := store.User{Username: input.Username, Email: input.Email, Role: input.Role}
	created, rawToken, err := a.Store.CreatePendingUserActivation(r.Context(), user, time.Now().UTC())
	if errors.Is(err, store.ErrUserActivationDuplicate) {
		writeAPIError(w, http.StatusConflict, "DUPLICATE_USER", "The username or email address is already in use.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	activationURL := strings.TrimRight(origin, "/") + a.requestBaseURLPrefix(r) + "/server/auth/activate/" + url.PathEscape(rawToken)
	delivery := "unavailable"
	activationURLResponse := &activationURL
	if a.emailConfigured() {
		message := service.EmailMessage{
			To:      input.Email,
			Subject: "Activate your account",
			Text:    "Hello " + input.Username + ",\n\nSet your password using this one-time link. It expires in 24 hours:\n\n" + activationURL + "\n",
		}
		if a.sendEmail(r.Context(), message) == nil {
			delivery = "sent"
			activationURLResponse = nil
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": userActivationCreateResponse{
		ID: created.ID, Username: created.Username, Email: maskModerationEmail(created.Email), Status: "pending_activation",
		ActivationURL: activationURLResponse, Delivery: delivery,
	}})
}

// userAccountActivation handles the server-rendered password setup flow.
func (a *App) userAccountActivation(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		http.NotFound(w, r)
		return
	}
	token := r.PathValue("token")
	if token == "" || len(token) > 128 {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		valid, err := a.Store.UserActivationValid(r.Context(), token, time.Now().UTC())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !valid {
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			a.renderUserActivationForm(w, r, "This activation link is invalid or expired.", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			return
		}
		a.renderUserActivationForm(w, r, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 4096, "password", "password_confirm"); err != nil || !a.validUserCSRF(r) {
		http.Error(w, "The activation form expired or could not be read.", http.StatusForbidden)
		return
	}
	password := r.FormValue("password")
	if len(password) < 12 || len(password) > 1024 || password != r.FormValue("password_confirm") {
		a.renderUserActivationForm(w, r, "Enter matching passwords containing 12 to 1024 characters.", http.StatusUnprocessableEntity)
		return
	}
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		if errors.Is(err, service.ErrPasswordSurroundingWhitespace) {
			a.renderUserActivationForm(w, r, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		a.internalError(w, r, err)
		return
	}
	err = a.Store.ActivateUserWithToken(r.Context(), token, passwordHash, time.Now().UTC())
	if errors.Is(err, store.ErrInvalidUserActivation) {
		a.renderUserActivationForm(w, r, "This activation link is invalid or expired.", http.StatusBadRequest)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/server/auth/login?activation=complete", http.StatusSeeOther)
}

func (a *App) renderUserActivationForm(w http.ResponseWriter, r *http.Request, message string, status int) {
	fields := []userField{
		{Name: "password", Label: "Password", Type: "password", Attrs: `minlength="12" maxlength="1024" autocomplete="new-password" required`},
		{Name: "password_confirm", Label: "Confirm password", Type: "password", Attrs: `minlength="12" maxlength="1024" autocomplete="new-password" required`},
	}
	a.newUserForm(w, r, "Set your password", r.URL.RequestURI(), fields, message, status)
}

func validActivationRequestHost(request *http.Request, domainsValue string, modes ...string) bool {
	if request == nil || strings.TrimSpace(request.Host) == "" {
		return false
	}
	host, _ := requestHost(request)
	return validEnvironmentHostname(host, selectedDomainMode(modes)) && domainAllowed(host, domainListForMode(domainsValue, selectedDomainMode(modes)))
}

func activationPublicOrigin(configuredOrigin, domainsValue string, request *http.Request, trustedProxy bool, modes ...string) (string, error) {
	configuredOrigin = strings.TrimSpace(configuredOrigin)
	if configuredOrigin != "" {
		if err := config.ValidatePublicOriginForMode(configuredOrigin, selectedDomainMode(modes), "usenexus"); err != nil {
			return "", errors.New("configured activation origin is invalid")
		}
		parsed, err := url.Parse(configuredOrigin)
		if err != nil {
			return "", errors.New("configured activation origin is invalid")
		}
		return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host), nil
	}
	domains := domainListForMode(domainsValue, selectedDomainMode(modes))
	if len(domains) == 0 {
		return "", errors.New("no valid public hostname is configured")
	}
	scheme := "https"
	if trustedProxy && request != nil {
		proxyScheme := strings.ToLower(firstHeaderValue(request.Header.Values("X-Forwarded-Proto")))
		if proxyScheme == "http" && !strings.HasSuffix(domains[0], ".onion") {
			return "", errors.New("clearnet activation origins require HTTPS")
		}
		if proxyScheme == "http" || proxyScheme == "https" {
			scheme = proxyScheme
		}
	}
	return scheme + "://" + domains[0], nil
}

func selectedDomainMode(modes []string) string {
	if len(modes) > 0 {
		return modes[0]
	}
	return "production"
}
