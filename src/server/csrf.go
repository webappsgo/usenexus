package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const csrfCookieName = "csrf_token"

func (a *App) csrfSecretKeys(ctx context.Context) ([][]byte, error) {
	if a == nil || a.Store == nil {
		return nil, errors.New("CSRF secret store is unavailable")
	}
	current, err := a.Store.AppSecret(ctx, "csrf_token_secret")
	if errors.Is(err, sql.ErrNoRows) {
		if err := a.Store.EnsureGeneratedAppSecrets(ctx); err != nil {
			return nil, err
		}
		current, err = a.Store.AppSecret(ctx, "csrf_token_secret")
	}
	if err != nil {
		return nil, err
	}
	decode := func(value string) ([]byte, error) {
		return base64.RawStdEncoding.DecodeString(value)
	}
	currentKey, err := decode(current.Value)
	if err != nil || len(currentKey) != 32 {
		return nil, errors.New("CSRF secret has an invalid encoding")
	}
	keys := [][]byte{currentKey}
	previous, err := a.Store.PreviousAppSecret(ctx, "csrf_token_secret", time.Now())
	if err == nil {
		previousKey, decodeErr := decode(previous.Value)
		if decodeErr != nil || len(previousKey) != 32 {
			return nil, errors.New("previous CSRF secret has an invalid encoding")
		}
		keys = append(keys, previousKey)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return keys, nil
}

func csrfMAC(key []byte, nonce string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("csrf-v1|" + nonce))
	return mac.Sum(nil)
}

func makeCSRFToken(key []byte) (string, error) {
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	return nonce + "." + hex.EncodeToString(csrfMAC(key, nonce)), nil
}

func (a *App) newCSRFToken(ctx context.Context) (string, error) {
	keys, err := a.csrfSecretKeys(ctx)
	if err != nil {
		return "", err
	}
	return makeCSRFToken(keys[0])
}

func validCSRFToken(token string, keys [][]byte) bool {
	nonce, encodedMAC, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(encodedMAC, ".") || len(encodedMAC) != sha256.Size*2 {
		return false
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(nonceBytes) != 32 || base64.RawURLEncoding.EncodeToString(nonceBytes) != nonce {
		return false
	}
	providedMAC, err := hex.DecodeString(encodedMAC)
	if err != nil {
		return false
	}
	valid := 0
	for _, key := range keys {
		valid |= subtle.ConstantTimeCompare(providedMAC, csrfMAC(key, nonce))
	}
	return valid == 1
}

func (a *App) validSignedCSRF(ctx context.Context, token string) bool {
	keys, err := a.csrfSecretKeys(ctx)
	return err == nil && validCSRFToken(token, keys)
}

func (a *App) issueCSRFToken(w http.ResponseWriter, r *http.Request) string {
	keys, err := a.csrfSecretKeys(r.Context())
	if err != nil {
		return ""
	}
	if cookie, err := r.Cookie(csrfCookieName); err == nil && validCSRFToken(cookie.Value, keys) {
		return cookie.Value
	}
	if w != nil {
		for _, header := range w.Header().Values("Set-Cookie") {
			pair, _, _ := strings.Cut(header, ";")
			name, value, ok := strings.Cut(pair, "=")
			if ok && name == csrfCookieName && validCSRFToken(value, keys) {
				return value
			}
		}
	}
	if r.Method != http.MethodGet {
		return ""
	}
	token, err := makeCSRFToken(keys[0])
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: token, Path: "/", MaxAge: 7200, Secure: a.csrfCookieSecure(r), SameSite: http.SameSiteStrictMode})
	return token
}

func csrfFormToken(r *http.Request) string {
	if token := r.Header.Get("X-CSRF-Token"); token != "" {
		return token
	}
	return r.PostFormValue("csrf_token")
}

func (a *App) validateCSRFCookieRequest(r *http.Request) bool {
	if !a.validateCSRFSource(r) {
		return false
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		a.logCSRFValidationFailure(r, "missing_cookie")
		return false
	}
	provided := csrfFormToken(r)
	if len(provided) != len(cookie.Value) || subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) != 1 {
		a.logCSRFValidationFailure(r, "token_mismatch")
		return false
	}
	if !a.validSignedCSRF(r.Context(), cookie.Value) {
		a.logCSRFValidationFailure(r, "invalid_mac")
		return false
	}
	return true
}

func (a *App) validateCSRFSource(r *http.Request) bool {
	source := strings.TrimSpace(r.Header.Get("Origin"))
	if source == "" {
		if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
			parsed, err := url.Parse(referer)
			if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
				a.logCSRFValidationFailure(r, "invalid_source")
				return false
			}
			source = parsed.Scheme + "://" + parsed.Host
		}
	}
	if source != "" && !a.isOwnOrigin(r, source) {
		a.logCSRFValidationFailure(r, "cross_site_source")
		return false
	}
	return true
}

func (a *App) logCSRFValidationFailure(r *http.Request, reason string) {
	if r == nil || r.URL == nil {
		return
	}
	entry := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "event": "security.csrf_failure", "ip": a.clientIP(r), "endpoint": r.URL.Path, "reason": reason}
	if err := a.appendPublicReportLog("security.log", entry); err != nil && a.Logger != nil {
		a.Logger.Warn("write CSRF security event", "error", err)
	}
}
