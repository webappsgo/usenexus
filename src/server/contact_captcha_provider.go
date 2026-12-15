package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (a *App) contactCaptchaProvider(r *http.Request) string {
	if a.isTorRequest(r) || a.isI2PRequest(r) {
		return "simple"
	}
	return strings.ToLower(strings.TrimSpace(a.configSnapshot().Server.Pages.Contact.Captcha))
}

func (a *App) verifyContactCaptcha(ctx context.Context, r *http.Request, id, answer, response string) bool {
	provider := a.contactCaptchaProvider(r)
	if response == "" {
		return a.consumeContactCaptcha(ctx, id, answer)
	}
	if provider != "recaptcha" && provider != "hcaptcha" {
		return false
	}
	secret := strings.TrimSpace(a.configSnapshot().Server.Pages.Contact.CaptchaSecretKey)
	if secret == "" {
		return false
	}
	endpoint := "https://www.google.com/recaptcha/api/siteverify"
	form := url.Values{"secret": {secret}, "response": {response}, "remoteip": {a.clientIP(r)}}
	if provider == "hcaptcha" {
		endpoint = "https://api.hcaptcha.com/siteverify"
		form = url.Values{"secret": {secret}, "response": {response}}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 5 * time.Second}
	result, err := client.Do(request)
	if err != nil {
		return false
	}
	if result.StatusCode != http.StatusOK {
		if err := result.Body.Close(); err != nil {
			return false
		}
		return false
	}
	body, err := io.ReadAll(io.LimitReader(result.Body, 32<<10))
	closeErr := result.Body.Close()
	if err != nil || closeErr != nil || len(body) == 32<<10 {
		return false
	}
	var verification struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &verification); err != nil {
		return false
	}
	return verification.Success
}
