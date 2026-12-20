package server

import (
	"net/http"
	"time"
)

func (a *App) adminEncryptionPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	csrf := ""
	csrf = a.adminCSRFCookie(w, r, session)
	security := a.configSnapshot().Server.Security
	lastRotated := ""
	if a.Store != nil {
		if row, err := a.Store.AppSecret(r.Context(), "encryption_key_rotated_at"); err == nil {
			if rotatedAt, err := time.Parse(time.RFC3339Nano, row.Value); err == nil {
				lastRotated = rotatedAt.UTC().Format("2006-01-02 15:04 UTC")
			}
		}
	}
	a.renderAdminEncryptionPage(w, r, csrf, security.EncryptionKey != "" && !security.EncryptionKeyUnreadable, security.EncryptionKeyVersion, lastRotated, r.URL.Query().Get("status"), http.StatusOK)
}
