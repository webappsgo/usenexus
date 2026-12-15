package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) authRefreshAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeAPIError(w, http.StatusBadRequest, "BEARER_NOT_REFRESHABLE", "Bearer tokens cannot be refreshed.")
		return
	}
	adminCookie, adminErr := r.Cookie(a.adminSessionCookieName())
	userCookie, userErr := r.Cookie(a.userSessionCookieName())
	hasAdmin, hasUser := adminErr == nil && adminCookie.Value != "", userErr == nil && userCookie.Value != ""
	if hasAdmin == hasUser {
		if hasAdmin {
			writeAPIError(w, http.StatusBadRequest, "AMBIGUOUS_SESSION", "Refresh requires exactly one active session cookie.")
			return
		}
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		return
	}
	if hasAdmin {
		a.refreshAdminSession(w, r, adminCookie.Value)
		return
	}
	a.refreshUserSession(w, r, userCookie.Value)
}

func (a *App) refreshAdminSession(w http.ResponseWriter, r *http.Request, raw string) {
	if len(raw) > 128 {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		return
	}
	now := time.Now().UTC()
	previousHash := service.HashToken(raw)
	session, err := a.Store.SessionByToken(r.Context(), previousHash)
	if err != nil || !session.ExpiresAt.After(now) || now.Sub(session.LastActive) >= a.adminSessionIdleDuration() {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		return
	}
	if !a.validSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "CSRF_FAILED", "The CSRF token is invalid.")
		return
	}
	token, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	expires := now.Add(a.adminSessionMaxAge())
	next := store.Session{TokenHash: service.HashToken(token), AdminID: session.AdminID, CSRFHash: service.HashToken(csrf), ExpiresAt: expires, LastActive: now, MustChangePassword: session.MustChangePassword}
	if err := a.Store.RotateSession(r.Context(), previousHash, next, now); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		} else {
			a.internalError(w, r, err)
		}
		return
	}
	a.setSessionCookie(w, r, token, expires)
	a.setCSRFCookie(w, r, csrf, expires)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"expires_at": expires}})
}

func (a *App) refreshUserSession(w http.ResponseWriter, r *http.Request, raw string) {
	if len(raw) > 128 {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		return
	}
	now := time.Now().UTC()
	previousHash := service.HashToken(raw)
	session, err := a.Store.UserSessionByToken(r.Context(), previousHash, now)
	if err != nil || now.Sub(session.LastActive) >= a.userSessionIdleDuration() {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		return
	}
	csrfCookie, err := r.Cookie(userCSRFCookie)
	csrfHeader := r.Header.Get("X-CSRF-Token")
	if err != nil || !service.CSRFMatches(csrfCookie.Value, session.CSRFHash) || subtleCompare(csrfCookie.Value, csrfHeader) != 1 {
		writeAPIError(w, http.StatusForbidden, "CSRF_FAILED", "The CSRF token is invalid.")
		return
	}
	token, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	expires := now.Add(a.userSessionMaxAge())
	next := store.UserSession{TokenHash: service.HashToken(token), UserID: session.UserID, CSRFHash: service.HashToken(csrf), IPAddress: a.clientIP(r), UserAgent: r.UserAgent(), ExpiresAt: expires, LastActive: now, MustChangePassword: session.MustChangePassword}
	if err := a.Store.RotateUserSession(r.Context(), previousHash, next, now); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid web session is required.")
		} else {
			a.internalError(w, r, err)
		}
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.userSessionCookieName(), Value: token, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), HttpOnly: a.configSnapshot().Server.Session.HTTPOnly, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	a.setUserCSRFCookie(w, r, csrf, expires)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"expires_at": expires}})
}
