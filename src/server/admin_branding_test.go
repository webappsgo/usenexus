package server

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminBrandingAPIStoresDataURIAsPrivateAssetAndEnforcesDecodedLimit(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_branding-data-uri-token"
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(data string) *httptest.ResponseRecorder {
		body := `{"branding":{"logo":"` + data + `"}}`
		request := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	encoded := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("test image"))
	response := call(encoded)
	if response.Code != http.StatusOK {
		t.Fatalf("branding update returned %d: %s", response.Code, response.Body.String())
	}
	stored := app.configSnapshot().Server.Branding.Logo
	if stored == encoded || filepath.Base(stored) != stored {
		t.Fatalf("data URI was not replaced by a local asset name: %q", stored)
	}
	assetPath := filepath.Join(filepath.Dir(app.ConfigPath), "assets", stored)
	info, err := os.Stat(assetPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("stored asset mode = %v, %v", info, err)
	}
	tooLarge := "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, (256<<10)+1))
	if response := call(tooLarge); response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized branding data URI returned %d: %s", response.Code, response.Body.String())
	}
	if app.configSnapshot().Server.Branding.Logo != stored {
		t.Fatal("rejected branding update changed the active logo")
	}
}
