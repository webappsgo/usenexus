package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestCanonicalBlockKey(t *testing.T) {
	for input, expected := range map[string]string{
		"192.0.2.4":        "192.0.2.4/32",
		"192.0.2.4/24":     "192.0.2.0/24",
		"::ffff:192.0.2.4": "192.0.2.4/32",
		"2001:db8::1":      "2001:db8::1/128",
	} {
		actual, err := canonicalBlockKey(input)
		if err != nil || actual != expected {
			t.Errorf("canonicalBlockKey(%q) = %q, %v; want %q", input, actual, err, expected)
		}
	}
	if _, err := canonicalBlockKey("not-an-ip"); err == nil {
		t.Fatal("invalid address was accepted")
	}
}

func TestAdminIPBlockAPIUsesManualBlockContract(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_ip-block-test"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	const base = "/api/v1/server/administration/security/blocked-ips"
	created := call(http.MethodPost, base, `{"ip":"192.0.2.20","duration":"2d"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("manual IP block returned %d: %s", created.Code, created.Body.String())
	}
	var createdPayload struct {
		Data store.IPBlock `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdPayload); err != nil {
		t.Fatal(err)
	}
	block := createdPayload.Data
	if block.IP != "192.0.2.20/32" || block.Type != store.BlockTypeTemporary || block.Reason != "manual" || block.BlockedBy != "operator" || block.AutoBlocked || block.ExpiresAt == nil || block.ExpiresAt.Sub(block.BlockedAt) != 48*time.Hour {
		t.Fatalf("created manual IP block = %+v", block)
	}
	duplicate := call(http.MethodPost, base, `{"ip":"192.0.2.20"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate active block returned %d: %s", duplicate.Code, duplicate.Body.String())
	}
	for _, body := range []string{`{"ip":"192.0.2.21","duration":"30s"}`, `{"ip":"192.0.2.21","duration":"366d"}`, `{"ip":"192.0.2.21","duration":"9223372036854775807d"}`} {
		if response := call(http.MethodPost, base, body); response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid block duration %s returned %d: %s", body, response.Code, response.Body.String())
		}
	}
	keyPath := base + "/192.0.2.20_32"
	extended := call(http.MethodPatch, keyPath, `{"extend":"24h"}`)
	if extended.Code != http.StatusOK || !strings.Contains(extended.Body.String(), `"type":"extended"`) {
		t.Fatalf("IP block extension returned %d: %s", extended.Code, extended.Body.String())
	}
	permanent := call(http.MethodPatch, keyPath, `{"permanent":true}`)
	if permanent.Code != http.StatusOK || !strings.Contains(permanent.Body.String(), `"type":"permanent"`) {
		t.Fatalf("permanent IP block update returned %d: %s", permanent.Code, permanent.Body.String())
	}
	stored, err := app.Store.GetIPBlock(t.Context(), block.IP)
	if err != nil || stored.ExpiresAt != nil || stored.Type != store.BlockTypePermanent {
		t.Fatalf("stored permanent IP block = %+v, %v", stored, err)
	}
	deleted := call(http.MethodDelete, keyPath, "")
	if deleted.Code != http.StatusOK {
		t.Fatalf("IP block release returned %d: %s", deleted.Code, deleted.Body.String())
	}
}

func TestParseBlockExtensionEnforcesOneMinuteToOneYear(t *testing.T) {
	for value, want := range map[string]time.Duration{"1m": time.Minute, "24h": 24 * time.Hour, "365d": 365 * 24 * time.Hour} {
		if got, ok := parseBlockExtension(value); !ok || got != want {
			t.Errorf("parseBlockExtension(%q) = %s, %v; want %s", value, got, ok, want)
		}
	}
	for _, value := range []string{"", "0m", "30s", "366d", "9223372036854775807d", "1w", "1.5h"} {
		if got, ok := parseBlockExtension(value); ok {
			t.Errorf("parseBlockExtension(%q) = %s, true; want invalid", value, got)
		}
	}
}

func TestRepeatedLoginFailuresEscalateIPBlock(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := &App{
		Store: database,
		Config: config.Config{Server: config.ServerConfig{Security: config.SecurityConfig{
			IPBlock: config.IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1h", MaxDuration: "168h"},
		}}},
		loginAttempts: make(map[string]loginWindow),
	}
	request := httptest.NewRequest("POST", "https://example.test/server/auth/login", nil)
	request.RemoteAddr = "192.0.2.11:12345"
	for i := 0; i < 10; i++ {
		app.recordLoginFailureAndMaybeBlock(request, "192.0.2.11:12345\x00attacker")
	}
	key := "192.0.2.11/32"
	first, err := database.GetIPBlock(context.Background(), key)
	if err != nil || !first.AutoBlocked || first.OffenseCount != 1 || first.Type != store.BlockTypeTemporary || first.ExpiresAt == nil || first.ExpiresAt.Sub(first.BlockedAt) != time.Hour {
		t.Fatalf("first automatic block = %+v, %v", first, err)
	}
	first.ExpiresAt = ptrTime(time.Now().Add(-time.Minute))
	if err := database.SaveIPBlock(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	app.loginAttempts["ip-block-attempts:192.0.2.11"] = loginWindow{}
	for i := 0; i < 10; i++ {
		app.recordLoginFailureAndMaybeBlock(request, "192.0.2.11:12345\x00attacker")
	}
	second, err := database.GetIPBlock(context.Background(), key)
	if err != nil || second.OffenseCount != 2 || second.Type != store.BlockTypeTemporary || second.ExpiresAt == nil || second.ExpiresAt.Sub(second.BlockedAt) != 4*time.Hour {
		t.Fatalf("second automatic block = %+v, %v", second, err)
	}
}

func ptrTime(value time.Time) *time.Time { return &value }

func TestAdminExpiredIPBlockPurgeRequiresSessionAndCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "block-admin", Email: "block-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "block-purge-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Hour).UTC()
	if err := app.Store.SaveIPBlock(ctx, store.IPBlock{IP: "192.0.2.0/24", Type: store.BlockTypeTemporary, Reason: "expired test", BlockedAt: expired.Add(-time.Hour), ExpiresAt: &expired}); err != nil {
		t.Fatal(err)
	}
	path := "/server/" + app.Config.Server.AdminPath + "/security/blocked-ips/expired/delete"
	call := func(csrf bool) *httptest.ResponseRecorder {
		form := url.Values{}
		if csrf {
			form.Set("csrf_token", csrfToken)
		}
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if denied := call(false); denied.Code != http.StatusForbidden {
		t.Fatalf("expired-block purge without form token returned %d", denied.Code)
	}
	response := call(true)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("expired-block purge returned %d: %s", response.Code, response.Body.String())
	}
	blocks, err := app.Store.ListIPBlocks(ctx, true)
	if err != nil || len(blocks) != 0 {
		t.Fatalf("expired blocks after purge = %+v, %v", blocks, err)
	}
}

func TestAdminIPBlockExportsDetailsAndBulkActions(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "ip-block-admin", Email: "ip-block-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "ip-block-admin")
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	if err := app.startSession(login, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	cookies := login.Result().Cookies()
	csrf := ""
	for _, cookie := range cookies {
		if cookie.Name == csrfCookieName {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("administrator session did not issue a CSRF cookie")
	}
	for index, address := range []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		block, err := newManualIPBlock(address, store.BlockTypeTemporary, "test block", admin.ID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			block.Reason = `quoted "reason"`
		}
		if err := app.Store.SaveIPBlock(t.Context(), block); err != nil {
			t.Fatal(err)
		}
	}
	handler := app.Handler()
	request := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		var body *strings.Reader
		if form == nil {
			body = strings.NewReader("")
		} else {
			form.Set("csrf_token", csrf)
			body = strings.NewReader(form.Encode())
		}
		r := negotiatedTestRequest(method, path, body)
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		return response
	}
	csvExport := request(http.MethodGet, "/server/administration/security/blocked-ips/export", nil)
	if csvExport.Code != http.StatusOK || !strings.Contains(csvExport.Header().Get("Content-Disposition"), "blocked-ips.csv") || !strings.Contains(csvExport.Body.String(), `"quoted ""reason"""`) {
		t.Fatalf("CSV export returned %d: %s", csvExport.Code, csvExport.Body.String())
	}
	jsonExport := request(http.MethodGet, "/server/administration/security/blocked-ips/export?format=json", nil)
	if jsonExport.Code != http.StatusOK || !strings.Contains(jsonExport.Header().Get("Content-Disposition"), "blocked-ips.json") || !strings.Contains(jsonExport.Body.String(), `"192.0.2.11/32"`) {
		t.Fatalf("JSON export returned %d: %s", jsonExport.Code, jsonExport.Body.String())
	}
	detail := request(http.MethodGet, "/server/administration/security/blocked-ips/192.0.2.12_32", nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Blocked IP details") || !strings.Contains(detail.Body.String(), "Make permanent") {
		t.Fatalf("IP block detail returned %d: %s", detail.Code, detail.Body.String())
	}
	extended := request(http.MethodPost, "/server/administration/security/blocked-ips/192.0.2.12_32/extend", url.Values{"duration": {"30m"}})
	if extended.Code != http.StatusSeeOther {
		t.Fatalf("IP block extension returned %d: %s", extended.Code, extended.Body.String())
	}
	permanent := request(http.MethodPost, "/server/administration/security/blocked-ips/192.0.2.12_32/permanent", url.Values{})
	if permanent.Code != http.StatusSeeOther {
		t.Fatalf("permanent block action returned %d: %s", permanent.Code, permanent.Body.String())
	}
	stored, err := app.Store.GetIPBlock(t.Context(), "192.0.2.12/32")
	if err != nil || stored.Type != store.BlockTypePermanent || stored.ExpiresAt != nil {
		t.Fatalf("permanent block state = %+v, %v", stored, err)
	}
	bulk := request(http.MethodPost, "/server/administration/security/blocked-ips/bulk", url.Values{"action": {"unblock"}, "ip": {"192.0.2.11/32", "192.0.2.13/32"}})
	if bulk.Code != http.StatusSeeOther {
		t.Fatalf("bulk unblock returned %d: %s", bulk.Code, bulk.Body.String())
	}
	for _, address := range []string{"192.0.2.11/32", "192.0.2.13/32"} {
		block, err := app.Store.GetIPBlock(t.Context(), address)
		if err != nil || block.ReleasedAt == nil {
			t.Errorf("bulk unblock did not retain released history for %s: %+v, %v", address, block, err)
		}
	}
	deleted := request(http.MethodPost, "/server/administration/security/blocked-ips/192.0.2.12_32/delete", url.Values{})
	if deleted.Code != http.StatusSeeOther {
		t.Fatalf("detail unblock returned %d: %s", deleted.Code, deleted.Body.String())
	}
	stored, err = app.Store.GetIPBlock(t.Context(), "192.0.2.12/32")
	if err != nil || stored.ReleasedAt == nil {
		t.Fatalf("detail unblock did not retain released history: %+v, %v", stored, err)
	}
}
