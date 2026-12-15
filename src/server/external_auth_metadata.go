package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (a *App) publicSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	provider, ok := findSAML(a.configSnapshot().Server.Auth.SAML.Providers, chi.URLParam(r, "provider"))
	if !ok || !a.configSnapshot().Server.Auth.SAML.Enabled || !provider.Enabled {
		http.NotFound(w, r)
		return
	}
	metadata := samlSPMetadata(provider)
	if metadata == "" {
		http.Error(w, "SAML service-provider metadata is unavailable.", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(metadata))
}
