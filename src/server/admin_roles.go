package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type roleRequest struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

func (a *App) adminRolesPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "create":
			permissions := r.Form["permissions"]
			if _, err := a.Store.CreateServerRole(r.Context(), r.FormValue("name"), permissions); err != nil {
				http.Error(w, "Unable to create role.", http.StatusBadRequest)
				return
			}
		case "delete":
			id, idErr := strconv.ParseInt(r.FormValue("id"), 10, 64)
			replacement, replacementErr := strconv.ParseInt(r.FormValue("replacement_role_id"), 10, 64)
			if idErr != nil || replacementErr != nil || a.Store.DeleteServerRole(r.Context(), id, replacement) != nil {
				http.Error(w, "Unable to delete role.", http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "Unknown role action.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/users/roles", http.StatusSeeOther)
		return
	}
	roles, err := a.Store.ServerRoles(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	cookie, _ := r.Cookie("usenexus_csrf")
	csrf := ""
	if cookie != nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	var body strings.Builder
	body.WriteString(`<p>Built-in roles cannot be changed. Custom roles use only the canonical read, write, delete, and moderate permissions.</p><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Name</th><th scope="col">Permissions</th><th scope="col">Type</th><th scope="col">Actions</th></tr></thead><tbody>`)
	for _, role := range roles {
		name := template.HTMLEscapeString(role.Name)
		permissions := template.HTMLEscapeString(strings.Join(role.Permissions, ", "))
		kind := "Custom"
		if role.Builtin {
			kind = "Built-in"
		}
		rolesBase := "/server/" + a.configSnapshot().Server.AdminPath + "/users/roles"
		message := "Edit or delete from the role details."
		if role.Builtin {
			message = "Built-in roles are immutable."
		}
		fmt.Fprintf(&body, `<tr><td><a href="%s/%d">%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>`, template.HTMLEscapeString(rolesBase), role.ID, name, permissions, kind, message)
	}
	body.WriteString(`</tbody></table></div><h2>Create role</h2><form method="post"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><input type="hidden" name="action" value="create"><label for="role-name">Role name</label><input id="role-name" name="name" required pattern="[a-z][a-z0-9_-]{1,63}"><fieldset><legend>Permissions</legend>`)
	for _, permission := range []string{"read", "write", "delete", "moderate"} {
		fmt.Fprintf(&body, `<label><input type="checkbox" name="permissions" value="%s"> %s</label>`, permission, permission)
	}
	body.WriteString(`<button type="submit">Create role</button></form>`)
	a.writeAdminUserForm(w, r, userPageData{Title: translateServerPageText(requestLanguage(r), "Server roles"), CSRF: csrf, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminRoleDetailPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	role, err := a.Store.ServerRoleByID(r.Context(), id)
	if err != nil {
		roleStoreError(w, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if role.Builtin {
			http.Error(w, "Built-in roles cannot be changed.", http.StatusForbidden)
			return
		}
		if err := a.Store.UpdateServerRole(r.Context(), id, r.FormValue("name"), r.Form["permissions"]); err != nil {
			roleStoreError(w, err)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/users/roles", http.StatusSeeOther)
		return
	}
	cookie, _ := r.Cookie("usenexus_csrf")
	csrf := ""
	if cookie != nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	roles, err := a.Store.ServerRoles(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<p><a href="/server/%s/users/roles">All roles</a></p><h2>%s</h2>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), template.HTMLEscapeString(role.Name))
	if role.Builtin {
		body.WriteString(`<p>Built-in roles are immutable.</p>`)
	} else {
		fmt.Fprintf(&body, `<form method="post"><input type="hidden" name="csrf_token" value="%s"><label for="role-name">Role name</label><input class="input" id="role-name" name="name" value="%s" required pattern="[a-z][a-z0-9_-]{1,63}"><fieldset><legend>Permissions</legend>`, template.HTMLEscapeString(csrf), template.HTMLEscapeString(role.Name))
		for _, permission := range []string{"read", "write", "delete", "moderate"} {
			checked := ""
			if containsString(role.Permissions, permission) {
				checked = " checked"
			}
			fmt.Fprintf(&body, `<label><input type="checkbox" name="permissions" value="%s"%s> %s</label>`, permission, checked, permission)
		}
		body.WriteString(`</fieldset><button class="btn btn-primary" type="submit">Save role</button></form>`)
		if len(roles) > 1 {
			fmt.Fprintf(&body, `<h2>Delete role</h2><form method="post" action="/server/%s/users/roles/%d/delete"><input type="hidden" name="csrf_token" value="%s"><label for="role-confirm">Type %s to confirm</label><input class="input" id="role-confirm" name="confirm" required><label for="replacement-role">Reassign users to</label><select id="replacement-role" name="replacement_role_id" required>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), role.ID, template.HTMLEscapeString(csrf), template.HTMLEscapeString(role.Name))
			for _, replacement := range roles {
				if replacement.ID != role.ID {
					fmt.Fprintf(&body, `<option value="%d">%s</option>`, replacement.ID, template.HTMLEscapeString(replacement.Name))
				}
			}
			body.WriteString(`</select><button class="btn btn-danger" type="submit">Delete role</button></form>`)
		}
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Edit role", CSRF: csrf, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminRoleDeletePage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	role, err := a.Store.ServerRoleByID(r.Context(), id)
	if err != nil {
		roleStoreError(w, err)
		return
	}
	if role.Builtin || r.FormValue("confirm") != role.Name {
		http.Error(w, "Type the exact custom role name to delete it.", http.StatusUnprocessableEntity)
		return
	}
	replacement, err := strconv.ParseInt(r.FormValue("replacement_role_id"), 10, 64)
	if err != nil || a.Store.DeleteServerRole(r.Context(), id, replacement) != nil {
		http.Error(w, "Unable to delete role or reassign its users.", http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/users/roles", http.StatusSeeOther)
}

func (a *App) adminRolesAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method != http.MethodGet
	if _, ok := a.adminAPIRequest(w, r, mutating); !ok {
		return
	}
	idText := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/roles"), "/")
	if idText == "" {
		switch r.Method {
		case http.MethodGet:
			roles, err := a.Store.ServerRoles(r.Context())
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": roles})
		case http.MethodPost:
			var request roleRequest
			if err := decodeJSONBody(w, r, &request); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid role object is required.")
				return
			}
			role, err := a.Store.CreateServerRole(r.Context(), request.Name, request.Permissions)
			if err != nil {
				roleStoreError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": role})
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
		return
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Role ID is invalid.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		role, err := a.Store.ServerRoleByID(r.Context(), id)
		if err != nil {
			roleStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": role})
	case http.MethodPatch:
		var request roleRequest
		if err := decodeJSONBody(w, r, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid role object is required.")
			return
		}
		if err := a.Store.UpdateServerRole(r.Context(), id, request.Name, request.Permissions); err != nil {
			roleStoreError(w, err)
			return
		}
		role, err := a.Store.ServerRoleByID(r.Context(), id)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": role})
	case http.MethodDelete:
		var request struct {
			ReplacementRoleID int64 `json:"replacement_role_id"`
		}
		if err := decodeJSONBody(w, r, &request); err != nil || request.ReplacementRoleID < 1 {
			writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "replacement_role_id is required.")
			return
		}
		if err := a.Store.DeleteServerRole(r.Context(), id, request.ReplacementRoleID); err != nil {
			roleStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("multiple JSON values")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func roleStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrReplacementRoleNotFound):
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "The replacement role does not exist.")
	case errors.Is(err, sql.ErrNoRows):
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Role not found.")
	case strings.Contains(err.Error(), "built-in roles are immutable"):
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Built-in roles cannot be changed.")
	case strings.Contains(err.Error(), "same replacement role"):
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "A different replacement role is required.")
	case strings.Contains(err.Error(), "UNIQUE") || strings.Contains(strings.ToLower(err.Error()), "duplicate"):
		writeAPIError(w, http.StatusConflict, "CONFLICT", "A role with that name already exists.")
	case strings.Contains(err.Error(), "role name") || strings.Contains(err.Error(), "role permissions"):
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "Role name or permissions are invalid.")
	default:
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "The role or replacement role is invalid.")
	}
}
