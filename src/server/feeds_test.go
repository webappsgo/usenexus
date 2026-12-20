package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestPublicAtomAndRSSFeedsAreSafeAndCacheable(t *testing.T) {
	t.Setenv("DOMAIN", "")
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.public", Description: "Public group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Description: "Private group", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
	}
	articles := &service.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	for _, raw := range []string{
		"From: Reader <reader@example.test>\r\nSubject: Public & safe\r\nMessage-ID: <public-1@example.test>\r\nNewsgroups: comp.public\r\nDate: Tue, 01 Jan 2019 00:00:00 +0000\r\n\r\nPublic body\r\n",
		"From: Reader <reader@example.test>\r\nSubject: Newer public article\r\nMessage-ID: <public-2@example.test>\r\nNewsgroups: comp.public\r\nDate: Wed, 01 Jan 2020 00:00:00 +0000\r\n\r\nNewer body\r\n",
	} {
		if _, err := articles.Ingest(ctx, []byte(raw), "nntp"); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Server.SEO.Feed.Title = "News & lists"
	cfg.Server.SEO.Feed.MaxItems = 10
	cfg.Server.PublicOrigin = "http://news.example.org"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	atomRequest := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	atomRequest.Host = "news.example.org"
	atomResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(atomResponse, atomRequest)
	atom := atomResponse.Body.String()
	if atomResponse.Code != http.StatusOK || atomResponse.Header().Get("Content-Type") != atomFeedType || atomResponse.Header().Get("Cache-Control") != "public, max-age=300" || !strings.Contains(atom, `<feed xmlns="http://www.w3.org/2005/Atom">`) || !strings.Contains(atom, "Public &amp; safe") || strings.Contains(atom, "Private only") || strings.Contains(atom, "Public body") {
		t.Fatalf("public Atom feed status=%d headers=%v body=%s", atomResponse.Code, atomResponse.Header(), atom)
	}
	conditional := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	conditional.Host = "news.example.org"
	conditional.Header.Set("If-None-Match", atomResponse.Header().Get("ETag"))
	conditionalResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(conditionalResponse, conditional)
	if conditionalResponse.Code != http.StatusNotModified || conditionalResponse.Body.Len() != 0 {
		t.Fatalf("conditional Atom feed status=%d body=%q", conditionalResponse.Code, conditionalResponse.Body.String())
	}
	modifiedSince := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	modifiedSince.Host = "news.example.org"
	modifiedSince.Header.Set("If-Modified-Since", atomResponse.Header().Get("Last-Modified"))
	modifiedSinceResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(modifiedSinceResponse, modifiedSince)
	if modifiedSinceResponse.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since status=%d", modifiedSinceResponse.Code)
	}
	precedence := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	precedence.Host = "news.example.org"
	precedence.Header.Set("If-None-Match", `"different"`)
	precedence.Header.Set("If-Modified-Since", atomResponse.Header().Get("Last-Modified"))
	precedenceResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(precedenceResponse, precedence)
	if precedenceResponse.Code != http.StatusOK {
		t.Fatalf("If-None-Match precedence status=%d", precedenceResponse.Code)
	}

	rssRequest := negotiatedTestRequest(http.MethodGet, "/rss.xml", nil)
	rssRequest.Host = "news.example.org"
	rssResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rssResponse, rssRequest)
	if rssResponse.Code != http.StatusOK || rssResponse.Header().Get("Content-Type") != rssFeedType || !strings.Contains(rssResponse.Body.String(), "<rss version=\"2.0\">") || !strings.Contains(rssResponse.Body.String(), "Public &amp; safe") || strings.Contains(rssResponse.Body.String(), "Private only") {
		t.Fatalf("public RSS feed status=%d headers=%v body=%s", rssResponse.Code, rssResponse.Header(), rssResponse.Body.String())
	}
	cfg.Server.SEO.Feed.MaxItems = 1
	app.Config.Server.SEO.Feed.MaxItems = 1
	limitedRequest := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	limitedRequest.Host = "news.example.org"
	limitedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(limitedResponse, limitedRequest)
	if strings.Contains(limitedResponse.Body.String(), "Public &amp; safe") || !strings.Contains(limitedResponse.Body.String(), "Newer public article") {
		t.Fatalf("feed item limit/order is incorrect: %s", limitedResponse.Body.String())
	}
	privateRequest := negotiatedTestRequest(http.MethodGet, "/groups/comp.private/feed.xml", nil)
	privateRequest.Host = "news.example.org"
	privateResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(privateResponse, privateRequest)
	if privateResponse.Code != http.StatusNotFound {
		t.Fatalf("private group feed status=%d body=%q", privateResponse.Code, privateResponse.Body.String())
	}
	missingRequest := negotiatedTestRequest(http.MethodGet, "/groups/comp.missing/feed.xml", nil)
	missingRequest.Host = "news.example.org"
	missingResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(missingResponse, missingRequest)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing group feed status=%d", missingResponse.Code)
	}
	groupRequest := negotiatedTestRequest(http.MethodGet, "/groups/comp.public/rss.xml", nil)
	groupRequest.Host = "news.example.org"
	groupResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(groupResponse, groupRequest)
	if groupResponse.Code != http.StatusOK || !strings.Contains(groupResponse.Body.String(), "/groups/comp.public/rss.xml") {
		t.Fatalf("per-group RSS feed status=%d body=%s", groupResponse.Code, groupResponse.Body.String())
	}
	groupAtomRequest := negotiatedTestRequest(http.MethodGet, "/groups/comp.public/feed.xml", nil)
	groupAtomRequest.Host = "news.example.org"
	groupAtomResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(groupAtomResponse, groupAtomRequest)
	if groupAtomResponse.Code != http.StatusOK || !strings.Contains(groupAtomResponse.Body.String(), "/groups/comp.public/feed.xml") {
		t.Fatalf("per-group Atom feed status=%d body=%s", groupAtomResponse.Code, groupAtomResponse.Body.String())
	}
	headRequest := negotiatedTestRequest(http.MethodHead, "/feed.xml", nil)
	headRequest.Host = "news.example.org"
	headResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(headResponse, headRequest)
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 {
		t.Fatalf("feed HEAD status=%d body=%q", headResponse.Code, headResponse.Body.String())
	}
}

func TestEmptyFeedAndConditionalLastModified(t *testing.T) {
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
	cfg := config.Default()
	cfg.Server.PublicOrigin = "http://news.example.org"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/feed.xml", nil)
	request.Host = "news.example.org"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<feed xmlns=\"http://www.w3.org/2005/Atom\">") || response.Header().Get("Last-Modified") != "" {
		t.Fatalf("empty Atom feed status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestFeedTextAndEntityTagHelpers(t *testing.T) {
	if got := feedText("  hello\x01  world  ", 8); got != "hello wo" {
		t.Fatalf("sanitized feed text = %q", got)
	}
	if got := feedText("one two three", 8); got != "one two " {
		t.Fatalf("truncated feed text = %q", got)
	}
	for _, header := range []string{`"abc"`, `W/"abc"`, `"other", "abc"`, "*"} {
		if !matchesETag(header, `"abc"`) {
			t.Errorf("ETag %q did not match", header)
		}
	}
	if matchesETag(`"other"`, `"abc"`) {
		t.Fatal("unrelated ETag matched")
	}
	if got := feedText(strings.Repeat("é", 141), 140); len([]rune(got)) != 140 {
		t.Fatalf("unicode feed title has %d characters", len([]rune(got)))
	}
	if got := feedText(string([]byte{'a', 0xff, 'b'}), 10); got != "ab" {
		t.Fatalf("invalid UTF-8 feed text = %q", got)
	}
}

func TestPublicFeedsRequireAnAbsoluteOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	app := newPreferenceTestApp(t)
	for _, path := range []string{"/feed.xml", "/rss.xml"} {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Host = "localhost"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Errorf("feed %s status = %d, want 503", path, response.Code)
		}
	}
}
