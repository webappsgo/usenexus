package server

import (
	"net/http"
	"strings"
)

func (a *App) dpoContact() (string, string) {
	name := strings.TrimSpace(a.configSnapshot().Server.Contact.DPO.Name)
	email := strings.TrimSpace(a.configSnapshot().Server.Contact.DPO.Email)
	if email == "" {
		email = strings.TrimSpace(a.configSnapshot().Server.Contact.General.Email)
	}
	return name, email
}

func (a *App) dpoPage(w http.ResponseWriter, r *http.Request) {
	name, email := a.dpoContact()
	section := infoPageSection{Title: "Contact"}
	if name != "" {
		section.Text = name
	}
	if email != "" {
		section.Links = append(section.Links, infoPageLink{Text: email, URL: "mailto:" + email})
	} else {
		section.Links = append(section.Links, infoPageLink{Text: "Security information", URL: "/server/security"})
	}
	section.Links = append(section.Links, infoPageLink{Text: "Privacy policy", URL: "/server/privacy"})
	page := infoPageData{
		Title:       "Data Protection Officer",
		Description: "Contact the data protection officer or review this service's privacy policy.",
		Sections:    []infoPageSection{section},
	}
	writeInfoPage(w, r, translateInfoPageData(requestLanguage(r), a.configSnapshot().Server.APIVersion, page), a)
}

func (a *App) dpoJSON(w http.ResponseWriter, r *http.Request) {
	name, email := a.dpoContact()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{
		"name": name, "email": email, "privacy_url": a.BuildURL(r, "/server/privacy"),
	}})
}
