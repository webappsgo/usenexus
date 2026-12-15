package server

import (
	"net/http"
	"strconv"
	"strings"
)

func (a *App) adminUsersAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, false); !ok {
		return
	}
	limit, offset := 100, 0
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	role := strings.TrimSpace(r.URL.Query().Get("role"))
	if len(query) > 256 || len(role) > 64 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Search and role filters exceed their maximum length.")
		return
	}
	switch status {
	case "", "active", "disabled", "pending_verification":
	default:
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "status must be active, disabled, or pending_verification.")
		return
	}
	if value := strings.TrimSpace(r.URL.Query().Get("limit")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "limit must be between 1 and 100.")
			return
		}
		limit = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("offset")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "offset must be a non-negative integer.")
			return
		}
		offset = parsed
	}
	users, err := a.Store.SearchUsersForModeration(r.Context(), query, status, role, limit+1, offset)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	hasMore := len(users) > limit
	if hasMore {
		users = users[:limit]
	}
	data := make([]map[string]any, 0, len(users))
	for _, user := range users {
		status := "active"
		if user.Suspended {
			status = "disabled"
		} else if !user.Verified {
			status = "pending_verification"
		}
		data = append(data, map[string]any{
			"id":       user.ID,
			"username": user.Username,
			"email":    maskModerationEmail(user.Email),
			"role":     user.Role,
			"status":   status,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"data":     data,
		"count":    len(data),
		"limit":    limit,
		"offset":   offset,
		"has_more": hasMore,
	})
}
