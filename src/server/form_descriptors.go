package server

import (
	"net/http"
)

type formFieldDescriptor struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	Required     bool   `json:"required"`
	MinLength    int    `json:"min_length,omitempty"`
	MaxLength    int    `json:"max_length,omitempty"`
	Autocomplete string `json:"autocomplete,omitempty"`
}

type formDescriptor struct {
	Title  string                `json:"title"`
	Method string                `json:"method"`
	Action string                `json:"action"`
	Fields []formFieldDescriptor `json:"fields"`
}

func (a *App) loginFormAPI(w http.ResponseWriter, r *http.Request) {
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/auth/login"
	descriptor := formDescriptor{
		Title:  "Sign in",
		Method: http.MethodPost,
		Action: base,
		Fields: []formFieldDescriptor{
			{Name: "identifier", Type: "text", Required: true, MaxLength: 254, Autocomplete: "username"},
			{Name: "password", Type: "password", Required: true, MaxLength: 1024, Autocomplete: "current-password"},
		},
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": descriptor})
}

func (a *App) registrationFormAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() || a.registrationMode() != "open" {
		http.NotFound(w, r)
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/auth/register"
	descriptor := formDescriptor{
		Title:  "Create account",
		Method: http.MethodPost,
		Action: base,
		Fields: []formFieldDescriptor{
			{Name: "username", Type: "text", Required: true, MinLength: 2, MaxLength: 39, Autocomplete: "username"},
			{Name: "email", Type: "email", Required: true, MaxLength: 254, Autocomplete: "email"},
			{Name: "password", Type: "password", Required: true, MinLength: 12, MaxLength: 1024, Autocomplete: "new-password"},
		},
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": descriptor})
}
