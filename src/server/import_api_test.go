package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestImportAPIDryRunAndMboxPersistence(t *testing.T) {
	app, database, token, _, _ := newPeerAdminTestApp(t)
	app.DataDir = t.TempDir()
	sourceRoot := filepath.Join(app.DataDir, "imports")
	if err := os.MkdirAll(sourceRoot, 0700); err != nil {
		t.Fatal(err)
	}
	mbox := "From sender@example.test Sat Jan  1 00:00:00 2022\n" +
		"Message-ID: <imported@example.test>\nFrom: sender@example.test\nSubject: Imported\n\nImported body\n"
	if err := os.WriteFile(filepath.Join(sourceRoot, "archive.mbox"), []byte(mbox), 0600); err != nil {
		t.Fatal(err)
	}
	app.DataDir = filepath.Dir(sourceRoot)
	dryRun := importAPIRequest(app, token, `{"group":"comp.imported","create_group":true,"mbox_file":"archive.mbox","dry_run":true}`)
	if dryRun.Code != http.StatusOK || !strings.Contains(dryRun.Body.String(), `"dry_run":true`) {
		t.Fatalf("dry-run response = %d %s", dryRun.Code, dryRun.Body.String())
	}
	if _, err := database.GroupByName(context.Background(), "comp.imported"); err == nil {
		t.Fatal("dry-run changed the server database")
	}
	response := importAPIRequest(app, token, `{"group":"comp.imported","create_group":true,"mbox_file":"archive.mbox"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("import response = %d %s", response.Code, response.Body.String())
	}
	var body struct {
		Data struct {
			Imported map[string]int `json:"imported"`
			Skipped  int            `json:"skipped"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Imported["groups"] != 1 || body.Data.Imported["articles"] != 1 || body.Data.Skipped != 0 {
		t.Fatalf("import counts = %+v", body.Data)
	}
	if _, raw, err := database.PublicArticle(context.Background(), "<imported@example.test>"); err != nil || !strings.Contains(string(raw), "Imported body") {
		t.Fatalf("imported article body = %q, %v", raw, err)
	}
	again := importAPIRequest(app, token, `{"group":"comp.imported","create_group":true,"mbox_file":"archive.mbox"}`)
	if again.Code != http.StatusOK || !strings.Contains(again.Body.String(), `"duplicates":2`) {
		t.Fatalf("repeat import response = %d %s", again.Code, again.Body.String())
	}
}

func TestImportAPIImportsINNPeerDefinitionsWithoutCredentials(t *testing.T) {
	app, database, token, _, _ := newPeerAdminTestApp(t)
	app.DataDir = t.TempDir()
	sourceRoot := filepath.Join(app.DataDir, "imports")
	if err := os.MkdirAll(filepath.Join(sourceRoot, "spool"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceRoot, "active"), []byte("comp.imported 1 1 y\n"), 0600); err != nil {
		t.Fatal(err)
	}
	peerConfig := "peer news.example.test {\n  ip-name: feed.example.test\n  port-number: 563\n  use-tls: true\n  password: ignored-secret\n}\n"
	if err := os.WriteFile(filepath.Join(sourceRoot, "innfeed.conf"), []byte(peerConfig), 0600); err != nil {
		t.Fatal(err)
	}
	payload := `{"inn_spool_dir":"spool","active_file":"active","peer_config_file":"innfeed.conf"}`
	dryRun := importAPIFormatRequest(app, token, "inn", strings.TrimSuffix(payload, "}")+`,"dry_run":true}`)
	if dryRun.Code != http.StatusOK || !strings.Contains(dryRun.Body.String(), `"peers":1`) {
		t.Fatalf("INN peer dry run = %d %s", dryRun.Code, dryRun.Body.String())
	}
	if peers, err := database.ListPeers(context.Background()); err != nil || len(peers) != 0 {
		t.Fatalf("dry-run created peers = %+v, %v", peers, err)
	}
	response := importAPIFormatRequest(app, token, "inn", payload)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"peers":1`) {
		t.Fatalf("INN peer import = %d %s", response.Code, response.Body.String())
	}
	peers, err := database.ListPeers(context.Background())
	if err != nil || len(peers) != 1 || peers[0].Hostname != "feed.example.test" || peers[0].Port != 563 || !peers[0].TLS || peers[0].HasCredentials {
		t.Fatalf("persisted imported peers = %+v, %v", peers, err)
	}
}

func TestImportAPIMailman3TemplateMapPersistsListTemplates(t *testing.T) {
	app, database, token, _, _ := newPeerAdminTestApp(t)
	app.DataDir = t.TempDir()
	sourceRoot := filepath.Join(app.DataDir, "imports")
	if err := os.MkdirAll(sourceRoot, 0700); err != nil {
		t.Fatal(err)
	}
	mailmanDB, err := sql.Open("sqlite", filepath.Join(sourceRoot, "mailman.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mailinglist (list_id TEXT, mail_host TEXT, list_name TEXT, display_name TEXT, description TEXT)`,
		`CREATE TABLE member (mailinglist_id TEXT, address_id TEXT, delivery_mode TEXT)`,
		`CREATE TABLE address (address_id TEXT, email TEXT)`,
		`CREATE TABLE template (id INTEGER, name TEXT, context TEXT, uri TEXT, username TEXT, password TEXT)`,
		`INSERT INTO mailinglist VALUES ('announce-id', 'lists.example.test', 'announce', 'Announcements', 'List')`,
		`INSERT INTO template VALUES (1, 'list:user:notice:welcome', 'announce-id', 'https://templates.example.test/welcome.txt', '', '')`,
	} {
		if _, err := mailmanDB.Exec(statement); err != nil {
			t.Fatalf("create Mailman 3 database fixture: %v", err)
		}
	}
	if err := mailmanDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceRoot, "welcome.txt"), []byte("Welcome {display_name}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uriHash := sha256.Sum256([]byte("https://templates.example.test/welcome.txt"))
	manifest := `{"templates":[{"scope":"list","context":"announce-id","name":"list:user:notice:welcome","uri_sha256":"` + hex.EncodeToString(uriHash[:]) + `","file":"welcome.txt"}]}`
	if err := os.WriteFile(filepath.Join(sourceRoot, "mailman3-template-map.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	response := importAPIFormatRequest(app, token, "mailman3", `{"database_dsn":"mailman.sqlite","list":"announce"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"groups":1`) || !strings.Contains(response.Body.String(), `"warnings":["Mailman 3 list \"announce\" has no non-null allow_list_posts value; announcement-only behavior was not inferred"]`) {
		t.Fatalf("Mailman 3 import response = %d %s", response.Code, response.Body.String())
	}
	group, err := database.GroupByName(context.Background(), "announce")
	if err != nil || group.WelcomeTemplate == nil || *group.WelcomeTemplate != "Welcome {display_name}\n" {
		t.Fatalf("imported list welcome template = %+v, %v", group, err)
	}
}

func importAPIRequest(app *App, token, payload string) *httptest.ResponseRecorder {
	return importAPIFormatRequest(app, token, "mbox", payload)
}

func importAPIFormatRequest(app *App, token, format, payload string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/imports/"+format, strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("format", format)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	app.importAPI(response, request)
	return response
}

func TestImportAPIRequiresServerAdmin(t *testing.T) {
	directory := t.TempDir()
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(directory, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.DataDir = directory
	response := importAPIRequest(app, "", `{}`)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated import response = %d %s", response.Code, response.Body.String())
	}
}

func TestImportAPIEnforcesConfiguredSourceLimits(t *testing.T) {
	app, _, token, _, _ := newPeerAdminTestApp(t)
	app.DataDir = t.TempDir()
	sourceRoot := filepath.Join(app.DataDir, "imports")
	if err := os.MkdirAll(sourceRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceRoot, "archive.mbox"), []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Import.MaxFileSize = "5"
	})
	response := importAPIRequest(app, token, `{"group":"comp.imported","mbox_file":"archive.mbox","dry_run":true}`)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "IMPORT_FAILED") {
		t.Fatalf("oversized source response = %d %s", response.Code, response.Body.String())
	}
}
