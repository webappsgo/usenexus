package server

import (
	"context"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/importer"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSitemapListsAbsoluteIndexablePagesAndPublicGroups(t *testing.T) {
	t.Setenv("DOMAIN", "")
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.public", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.blocked", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	createdAt := time.Date(2024, time.March, 5, 12, 0, 0, 0, time.UTC)
	for _, item := range []importer.Article{
		{
			Group: "comp.public", MessageID: "<public@example.test>", Subject: "Public article",
			From: "sender@example.test", Date: createdAt,
			Raw: []byte("Message-ID: <public@example.test>\nFrom: sender@example.test\nSubject: Public article\nDate: Tue, 05 Mar 2024 12:00:00 +0000\nNewsgroups: comp.public\n\nPublic body\n"),
		},
		{
			Group: "comp.private", MessageID: "<private@example.test>", Subject: "Private article",
			From: "sender@example.test", Date: createdAt,
			Raw: []byte("Message-ID: <private@example.test>\nFrom: sender@example.test\nSubject: Private article\nDate: Tue, 05 Mar 2024 12:00:00 +0000\nNewsgroups: comp.private\n\nPrivate body\n"),
		},
	} {
		if imported, err := database.ImportArticle(context.Background(), item, filepath.Join(t.TempDir(), "spool")); err != nil || !imported {
			t.Fatalf("import %s article = %v, %v", item.Group, imported, err)
		}
	}
	for _, user := range []store.User{
		{Username: "public-reader", Email: "public@example.test", PasswordHash: "hash"},
		{Username: "private-reader", Email: "private@example.test", PasswordHash: "hash"},
		{Username: "org-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true},
	} {
		if err := database.CreateUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	private, err := database.UserByUsername(context.Background(), "private-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateUserPrivacySettings(context.Background(), private.ID, store.UserPrivacySettings{Visibility: "private"}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(context.Background(), "org-owner")
	if err != nil {
		t.Fatal(err)
	}
	for _, organization := range []store.Organization{
		{Slug: "public-team", Name: "Public Team", Visibility: "public"},
		{Slug: "private-team", Name: "Private Team", Visibility: "private"},
	} {
		if _, err := database.CreateOrganization(context.Background(), organization, owner.ID); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Server.Mode = "development"
	cfg.Server.PublicOrigin = "http://example.test"
	cfg.Web.Robots.Deny = []string{"/groups/comp.blocked"}
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := httptest.NewRequest(http.MethodGet, "http://example.test/sitemap.xml", nil)
	response := httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("sitemap status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	var document struct {
		XMLName xml.Name `xml:"urlset"`
		URLs    []struct {
			Location   string `xml:"loc"`
			LastMod    string `xml:"lastmod"`
			ChangeFreq string `xml:"changefreq"`
			Priority   string `xml:"priority"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("parse sitemap XML: %v", err)
	}
	locations := make(map[string]bool, len(document.URLs))
	metadata := make(map[string]struct{ frequency, priority string }, len(document.URLs))
	lastModified := make(map[string]string, len(document.URLs))
	for _, item := range document.URLs {
		locations[item.Location] = true
		metadata[item.Location] = struct{ frequency, priority string }{item.ChangeFreq, item.Priority}
		lastModified[item.Location] = item.LastMod
		if !strings.HasPrefix(item.Location, "http://example.test/") {
			t.Errorf("sitemap location %q is not an absolute request-aware URL", item.Location)
		}
	}
	for _, path := range []string{"/", "/groups", "/groups/comp.public", "/orgs/public-team", "/users/public-reader", "/server/docs/swagger", "/server/docs/graphql"} {
		if !locations["http://example.test"+path] {
			t.Errorf("sitemap is missing public route %q", path)
		}
	}
	publicArticleURL := "http://example.test/articles/" + url.PathEscape("<public@example.test>")
	if !locations[publicArticleURL] {
		t.Errorf("sitemap is missing public article permalink %q", publicArticleURL)
	}
	if got := lastModified[publicArticleURL]; got != "2024-03-05" {
		t.Errorf("public article lastmod = %q, want 2024-03-05", got)
	}
	if got := metadata["http://example.test/"].frequency; got != "daily" {
		t.Errorf("homepage change frequency = %q, want daily", got)
	}
	if got := metadata["http://example.test/server/docs/swagger"].priority; got != "0.7" {
		t.Errorf("API documentation priority = %q, want 0.7", got)
	}
	for _, path := range []string{
		"/groups/comp.private", "/groups/comp.blocked", "/orgs/private-team", "/users/private-reader",
		"/articles/" + url.PathEscape("<private@example.test>"),
		"/users", "/users/profile", "/users/settings", "/users/data/export",
		"/orgs/create", "/server/preferences", "/server/auth/register",
		"/server/administration/setup", "/server/contact",
	} {
		if locations["http://example.test"+path] {
			t.Errorf("sitemap exposed excluded route %q", path)
		}
	}
	noOrgsConfig := cfg
	noOrgsConfig.Server.Orgs.Enabled = false
	noOrgsApp := New(noOrgsConfig, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	noOrgsResponse := httptest.NewRecorder()
	noOrgsApp.ServeHTTP(noOrgsResponse, httptest.NewRequest(http.MethodGet, "http://example.test/sitemap.xml", nil))
	var noOrgsDocument sitemapDocument
	if err := xml.Unmarshal(noOrgsResponse.Body.Bytes(), &noOrgsDocument); err != nil {
		t.Fatalf("parse sitemap with organizations disabled: %v", err)
	}
	for _, item := range noOrgsDocument.URLs {
		if strings.Contains(item.Location, "/orgs") {
			t.Errorf("sitemap listed organization URL while organizations are disabled: %q", item.Location)
		}
	}

	smallConfig := cfg
	smallConfig.Server.SEO.Sitemap.MaxURLs = 2
	splitApp := New(smallConfig, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	indexResponse := httptest.NewRecorder()
	splitApp.ServeHTTP(indexResponse, httptest.NewRequest(http.MethodGet, "http://example.test/sitemap.xml", nil))
	var index sitemapIndexDocument
	if err := xml.Unmarshal(indexResponse.Body.Bytes(), &index); err != nil || indexResponse.Code != http.StatusOK || len(index.Sitemaps) < 2 {
		t.Fatalf("configured sitemap index response status=%d entries=%d err=%v body=%s", indexResponse.Code, len(index.Sitemaps), err, indexResponse.Body.String())
	}
	if !strings.HasPrefix(index.Sitemaps[0].Location, "http://example.test/sitemap-1.xml") {
		t.Fatalf("sitemap index location is not absolute and request-aware: %q", index.Sitemaps[0].Location)
	}
	pageResponse := httptest.NewRecorder()
	splitApp.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "http://example.test/sitemap-1.xml", nil))
	var firstPage sitemapDocument
	if err := xml.Unmarshal(pageResponse.Body.Bytes(), &firstPage); err != nil || pageResponse.Code != http.StatusOK || len(firstPage.URLs) != 2 {
		t.Fatalf("configured sitemap page status=%d URLs=%d err=%v body=%s", pageResponse.Code, len(firstPage.URLs), err, pageResponse.Body.String())
	}
}

func TestSitemapPageCountAndRanges(t *testing.T) {
	if got := sitemapPageCount(sitemapURLLimit, sitemapURLLimit); got != 0 {
		t.Fatalf("page count at the protocol limit = %d, want 0", got)
	}
	if got := sitemapPageCount(sitemapURLLimit+1, sitemapURLLimit); got != 2 {
		t.Fatalf("page count above the protocol limit = %d, want 2", got)
	}
	if start, end, ok := sitemapPageRange(sitemapURLLimit+1, 2, sitemapURLLimit); !ok || start != sitemapURLLimit || end != sitemapURLLimit+1 {
		t.Fatalf("last sitemap page range = (%d, %d, %t), want (%d, %d, true)", start, end, ok, sitemapURLLimit, sitemapURLLimit+1)
	}
	if _, _, ok := sitemapPageRange(sitemapURLLimit+1, 3, sitemapURLLimit); ok {
		t.Fatal("out-of-range sitemap page was accepted")
	}
	if got := sitemapPageCount(5, 2); got != 3 {
		t.Fatalf("configured page count = %d, want 3", got)
	}
	if start, end, ok := sitemapPageRange(5, 3, 2); !ok || start != 4 || end != 5 {
		t.Fatalf("configured last page range = (%d, %d, %t), want (4, 5, true)", start, end, ok)
	}
	if got := effectiveSitemapURLLimit(sitemapURLLimit + 1); got != sitemapURLLimit {
		t.Fatalf("oversized configured limit = %d, want protocol limit %d", got, sitemapURLLimit)
	}
}

func TestSitemapRequiresAbsoluteOriginAndRobotsOmitsUnavailableSitemap(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/sitemap.xml", nil)
	request.Host = "localhost"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("sitemap status = %d, want 503: %s", response.Code, response.Body.String())
	}
	robots := app.renderRobotsText(request)
	if strings.Contains(robots, "Sitemap:") {
		t.Fatalf("robots.txt included an unresolved sitemap URL: %q", robots)
	}
}
