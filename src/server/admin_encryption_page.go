package server

import (
	"html/template"
	"net/http"
	"strings"
)

type encryptionKeyPageData struct {
	Action      string
	CSRF        string
	LastRotated string
	Message     string
	Version     int
	Configured  bool
}

var encryptionKeyPageTemplate = template.Must(template.New("admin-encryption-key").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card" aria-labelledby="encryption-key-heading">
  <h2 id="encryption-key-heading">{{t .Lang "At-rest encryption key"}}</h2>
  <p>{{t .Lang "This key protects sensitive server data stored at rest. The key material is never displayed here."}}</p>
  {{if .Message}}<p role="alert" class="error">{{tr .Lang .Message}}</p>{{end}}
  <dl>
    <dt>{{t .Lang "Configuration"}}</dt><dd>{{if .Configured}}{{t .Lang "Configured"}}{{else}}{{t .Lang "Unavailable"}}{{end}}</dd>
    <dt>{{t .Lang "Key version"}}</dt><dd>{{if .Configured}}{{.Version}}{{else}}{{t .Lang "Unavailable"}}{{end}}</dd>
    <dt>{{t .Lang "Last rotated"}}</dt><dd>{{if .LastRotated}}{{.LastRotated}}{{else}}{{t .Lang "No rotation recorded"}}{{end}}</dd>
  </dl>
</section>
<section class="section-card" aria-labelledby="rotate-encryption-key-heading">
  <h2 id="rotate-encryption-key-heading">{{t .Lang "Rotate encryption key"}}</h2>
  <p>{{t .Lang "Rotation re-encrypts protected data and retains the previous key for a 30-day recovery window. A second rotation is refused while that window is active."}}</p>
  <form method="post" action="{{.Action}}">
    <input type="hidden" name="csrf_token" value="{{.CSRF}}">
    <label for="encryption-key-password">{{t .Lang "Current administrator password"}}</label>
    <input class="input" id="encryption-key-password" name="password" type="password" autocomplete="current-password" required>
    <label for="encryption-key-confirm">{{t .Lang "Type ROTATE to confirm"}}</label>
    <input class="input" id="encryption-key-confirm" name="confirm" pattern="ROTATE" autocomplete="off" required>
    <label for="encryption-key-reason">{{t .Lang "Reason for rotation"}}</label>
    <textarea class="input" id="encryption-key-reason" name="reason" rows="4" minlength="10" maxlength="500" required></textarea>
    <button class="btn btn-danger" type="submit">{{t .Lang "Rotate encryption key"}}</button>
  </form>
</section>`))

func (a *App) renderAdminEncryptionPage(w http.ResponseWriter, r *http.Request, csrf string, configured bool, version int, lastRotated, message string, status int) {
	var body strings.Builder
	data := struct {
		encryptionKeyPageData
		Lang string
	}{encryptionKeyPageData{
		Action:      "/server/" + a.configSnapshot().Server.AdminPath + "/security/secrets/encryption_key/rotate",
		CSRF:        csrf,
		LastRotated: lastRotated,
		Message:     message,
		Version:     version,
		Configured:  configured,
	}, requestLanguage(r)}
	if err := encryptionKeyPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Encryption key", Body: template.HTML(body.String())}, status)
}
