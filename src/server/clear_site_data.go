package server

import (
	"net/http"
	"strings"
)

func (a *App) setClearSiteData(w http.ResponseWriter, event string, directives ...string) {
	config := a.configSnapshot().Web.Headers.ClearSiteData
	switch event {
	case "logout":
		if !config.OnLogout {
			return
		}
	case "account_delete":
		if !config.OnAccountDelete {
			return
		}
	case "consent_withdrawal":
		if !config.OnConsentWithdrawal {
			return
		}
	}
	if config.ExecutionContexts {
		directives = append(directives, "executionContexts")
	}
	quoted := make([]string, 0, len(directives))
	for _, directive := range directives {
		quoted = append(quoted, `"`+directive+`"`)
	}
	w.Header().Set("Clear-Site-Data", strings.Join(quoted, ", "))
}
