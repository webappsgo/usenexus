package server

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
)

func (a *App) authCheckAPI(w http.ResponseWriter, r *http.Request) {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || len(fields[1]) > 128 {
		a.rejectAuthCheck(w, r)
		return
	}
	token := fields[1]
	operatorToken := a.operatorTokenValue()
	if operatorToken != "" && len(token) == len(operatorToken) && subtle.ConstantTimeCompare([]byte(token), []byte(operatorToken)) == 1 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"kind": "operator"}})
		return
	}
	if a.Store == nil {
		a.rejectAuthCheck(w, r)
		return
	}
	now := time.Now()
	switch {
	case strings.HasPrefix(token, "adm_"):
		if apiToken, err := a.Store.AdminAPITokenByHash(r.Context(), service.HashToken(token), now); err == nil {
			data := map[string]string{"kind": "owner"}
			if apiToken.Scope == "agent" {
				data["scope"] = "agent"
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
			return
		}
	case strings.HasPrefix(token, "org_"):
		if apiToken, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(token), now); err == nil {
			data := map[string]string{"kind": "owner"}
			if apiToken.Scope == "agent" {
				data["scope"] = "agent"
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
			return
		}
	case strings.HasPrefix(token, userTokenPrefix):
		if apiToken, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(token), now); err == nil {
			data := map[string]string{"kind": "user"}
			if apiToken.Scope == "agent" {
				data["scope"] = "agent"
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
			return
		}
	}
	a.rejectAuthCheck(w, r)
}

func (a *App) rejectAuthCheck(w http.ResponseWriter, r *http.Request) {
	writeBearerUnauthorized(w, r, "A valid bearer token is required.")
}
