package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestCLIReleaseCatalogPublishesOnlyMatchingManifestEntries(t *testing.T) {
	dataDir := t.TempDir()
	directory := filepath.Join(dataDir, "cli")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("release binary")
	digest := sha256.Sum256(contents)
	filename := "usenexus-cli-linux-amd64"
	if err := os.WriteFile(filepath.Join(directory, filename), contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "usenexus-cli-linux-arm64"), []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := hex.EncodeToString(digest[:]) + "  " + filename + "\n" + strings.Repeat("0", 64) + "  usenexus-cli-linux-arm64\n"
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	app := &App{DataDir: dataDir}
	version, releases := app.cliReleaseCatalog()
	if version != "1.2.3" || len(releases) != 1 || releases["linux-amd64"].SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("catalog = version %q, releases %+v", version, releases)
	}
}

func TestCLIBinaryDownloadRequiresPublishedManifestEntry(t *testing.T) {
	dataDir := t.TempDir()
	cliDir := filepath.Join(dataDir, "cli")
	if err := os.Mkdir(cliDir, 0700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("verified cli executable")
	digest := sha256.Sum256(contents)
	filename := "usenexus-cli-linux-amd64"
	if err := os.WriteFile(filepath.Join(cliDir, filename), contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "version.txt"), []byte("1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "sha256.txt"), []byte(hex.EncodeToString(digest[:])+"  "+filename+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := &App{DataDir: dataDir}
	for _, test := range []struct {
		name string
		want int
	}{
		{name: filename, want: http.StatusOK},
		{name: "../secret", want: http.StatusNotFound},
		{name: "usenexus-cli-linux-arm64", want: http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/"+test.name, nil)
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("filename", test.name)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		response := httptest.NewRecorder()
		app.cliBinaryAPI(response, request)
		if response.Code != test.want {
			t.Errorf("download %q status = %d, want %d", test.name, response.Code, test.want)
		}
		if test.want == http.StatusOK && !bytes.Equal(response.Body.Bytes(), contents) {
			t.Errorf("download body = %q", response.Body.String())
		}
	}
}

func TestAutodiscoverUsesPublicVersionFieldsWithoutAdminSettings(t *testing.T) {
	app := &App{DataDir: t.TempDir(), version: "1.2.3"}
	app.Config.Server.APIVersion = "v3"
	app.Config.Server.AdminPath = "private-admin"
	app.Config.Server.Update.CLIMinVersion = "1.2.0"
	request := httptest.NewRequest(http.MethodGet, "https://news.example.test/api/autodiscover", nil)
	response := httptest.NewRecorder()
	app.autodiscoverAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("autodiscover status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	api, ok := envelope.Data["api"].(map[string]any)
	if !envelope.OK || !ok || api["current_version"] != "v3" || envelope.Data["version"] != "1.2.3" || envelope.Data["cli_min_version"] != "1.2.0" {
		t.Fatalf("autodiscover data = %+v", envelope.Data)
	}
	if _, exists := envelope.Data["admin_path"]; exists {
		t.Fatal("autodiscover exposed the admin path")
	}
	if _, ok := envelope.Data["cli_versions"].(map[string]any); !ok {
		t.Fatalf("cli_versions has type %T", envelope.Data["cli_versions"])
	}
}
