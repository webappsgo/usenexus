package server

import (
	"net/http"
	"strings"
)

const bearerChallengeRealm = "usenexus"

func setBearerUnauthorizedChallenge(w http.ResponseWriter, r *http.Request) {
	challenge := `Bearer realm="` + bearerChallengeRealm + `"`
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) > 0 && strings.EqualFold(fields[0], "Bearer") {
		challenge += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
}

func setBearerInsufficientScopeChallenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
}

func writeBearerUnauthorized(w http.ResponseWriter, r *http.Request, message string) {
	setBearerUnauthorizedChallenge(w, r)
	writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", message)
}
