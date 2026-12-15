package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminAPIIdentity(r *http.Request) (store.Admin, store.AdminAPIToken, bool) {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || len(fields[1]) == 0 || len(fields[1]) > 512 {
		return store.Admin{}, store.AdminAPIToken{}, false
	}
	operatorToken := a.operatorTokenValue()
	if operatorToken != "" && len(fields[1]) == len(operatorToken) && subtle.ConstantTimeCompare([]byte(fields[1]), []byte(operatorToken)) == 1 {
		return store.Admin{ID: "operator", Username: "operator"}, store.AdminAPIToken{Scope: "global"}, true
	}
	if a.Store != nil {
		if strings.HasPrefix(fields[1], "adm_") {
			token, err := a.Store.AdminAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
			if err == nil && a.Store.TouchAdminAPIToken(r.Context(), token.TokenHash, time.Now()) == nil {
				admin, err := a.Store.AdminByID(r.Context(), token.AdminID)
				if err == nil && !admin.Disabled {
					return admin, token, true
				}
			}
		}
		storedHash, err := a.Store.ClusterStateString(r.Context(), "cluster.api_key_hash")
		if err == nil && storedHash != "" {
			candidateHash := sha256.Sum256([]byte(fields[1]))
			if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hex.EncodeToString(candidateHash[:]))) == 1 {
				return store.Admin{ID: "cluster_api_key", Username: "cluster_api_key"}, store.AdminAPIToken{Scope: "global"}, true
			}
		}
	}
	return store.Admin{}, store.AdminAPIToken{}, false
}

func (a *App) adminBearerAPIRequest(w http.ResponseWriter, r *http.Request, mutating bool) (store.Admin, bool) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return store.Admin{}, false
	}
	if mutating && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return store.Admin{}, false
	}
	return admin, true
}

func (a *App) adminAPIRequest(w http.ResponseWriter, r *http.Request, mutating bool) (store.Admin, bool) {
	if session, admin, ok := a.currentAdmin(r); ok {
		if mutating && !a.validSessionCSRF(r, session) {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
			return store.Admin{}, false
		}
		return admin, true
	}
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return store.Admin{}, false
	}
	if mutating && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return store.Admin{}, false
	}
	return admin, true
}
