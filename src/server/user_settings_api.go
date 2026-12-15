package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func decodeSettingsPatch(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid settings object is required.")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid settings request.")
		return false
	}
	return true
}

func (a *App) userPrivacySettingsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	settings, err := a.Store.UserPrivacySettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPatch {
		var input struct {
			Visibility    *string `json:"visibility"`
			ShowEmail     *bool   `json:"show_email"`
			ShowActivity  *bool   `json:"show_activity"`
			ShowOrgs      *bool   `json:"show_orgs"`
			Searchable    *bool   `json:"searchable"`
			OrgVisibility *bool   `json:"org_visibility"`
		}
		if !decodeSettingsPatch(w, r, &input) {
			return
		}
		provided := false
		if input.Visibility != nil {
			settings.Visibility, provided = *input.Visibility, true
		}
		if input.ShowEmail != nil {
			settings.ShowEmail, provided = *input.ShowEmail, true
		}
		if input.ShowActivity != nil {
			settings.ShowActivity, provided = *input.ShowActivity, true
		}
		if input.ShowOrgs != nil {
			settings.ShowOrgs, provided = *input.ShowOrgs, true
		}
		if input.Searchable != nil {
			settings.Searchable, provided = *input.Searchable, true
		}
		if input.OrgVisibility != nil {
			settings.OrgVisibility, provided = *input.OrgVisibility, true
		}
		if !provided {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one privacy setting to update.")
			return
		}
		if err := a.Store.UpdateUserPrivacySettings(r.Context(), user.ID, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Privacy settings are invalid.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}

func (a *App) userAppearanceSettingsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	_, settings, err := a.Store.UserNotificationAppearanceSettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPatch {
		var input struct {
			Theme        *string `json:"theme"`
			FontSize     *string `json:"font_size"`
			DateFormat   *string `json:"date_format"`
			TimeFormat   *string `json:"time_format"`
			ReduceMotion *bool   `json:"reduce_motion"`
		}
		if !decodeSettingsPatch(w, r, &input) {
			return
		}
		provided := false
		if input.Theme != nil {
			settings.Theme, provided = *input.Theme, true
		}
		if input.FontSize != nil {
			settings.FontSize, provided = *input.FontSize, true
		}
		if input.DateFormat != nil {
			settings.DateFormat, provided = *input.DateFormat, true
		}
		if input.TimeFormat != nil {
			settings.TimeFormat, provided = *input.TimeFormat, true
		}
		if input.ReduceMotion != nil {
			settings.ReduceMotion, provided = *input.ReduceMotion, true
		}
		if !provided {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one appearance setting to update.")
			return
		}
		if err := a.Store.UpdateUserAppearanceSettings(r.Context(), user.ID, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Appearance settings are invalid.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}
