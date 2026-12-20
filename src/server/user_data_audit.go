package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) recordUserDataAudit(r *http.Request, event string, request store.UserDataRequest, state, result string, exportSize int64) {
	a.recordAudit(r, a.userDataAuditEntry(event, request, state, result, exportSize))
}

func (a *App) userDataAuditEntry(event string, request store.UserDataRequest, state, result string, exportSize int64) audit.Entry {
	subjectID := userDataAuditSubjectID(a.installationSecret(), request.ID, request.UserID)
	details := map[string]any{
		"state":      state,
		"result":     result,
		"subject_id": subjectID,
	}
	if exportSize > 0 {
		details["export_size_bytes"] = exportSize
	}
	if request.ErrorCode != "" {
		details["error_code"] = request.ErrorCode
	}
	return audit.Entry{
		Event:    event,
		Category: "users",
		Severity: "info",
		Actor:    audit.Actor{Type: "user", ID: subjectID},
		Target:   map[string]any{"type": "user_data_request", "id": request.ID},
		Details:  details,
		Result:   result,
	}
}

func userDataAuditSubjectID(key []byte, requestID, userID string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("user-data-subject\x00" + requestID + "\x00" + userID))
	return "sub_" + hex.EncodeToString(mac.Sum(nil)[:16])
}
