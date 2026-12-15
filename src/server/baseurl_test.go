package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestBaseURLMiddlewarePrefixesRoutesAndRedirects(t *testing.T) {
	app := &App{Config: config.Config{Server: config.ServerConfig{BaseURL: "/myproject"}}}
	next := app.baseURLMiddleware(app.pageChromeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/submit":
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case "/", "/groups":
			_, _ = w.Write([]byte(r.URL.Path))
		default:
			http.NotFound(w, r)
		}
	})))
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/myproject", want: "/"},
		{path: "/myproject/", want: "/"},
		{path: "/myproject/groups", want: "/groups"},
	} {
		response := httptest.NewRecorder()
		next.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || response.Body.String() != test.want {
			t.Errorf("GET %s = %d %q; want 200 %q", test.path, response.Code, response.Body.String(), test.want)
		}
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/myproject/submit", strings.NewReader(""))
	request.Header.Set("Accept", "text/html")
	next.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/myproject/login" {
		t.Fatalf("prefixed POST response = %d Location %q", response.Code, response.Header().Get("Location"))
	}
	response = httptest.NewRecorder()
	next.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/groups", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unprefixed route returned %d", response.Code)
	}
}

func TestPrefixHTMLURLsPreservesExternalAndAlreadyPrefixedLinks(t *testing.T) {
	input := `<a href="/groups">Groups</a><img src='/static/logo.svg'><form action="/myproject/login"></form><a href="//cdn.example.test/a"></a>`
	got := prefixHTMLURLs(input, "/myproject")
	want := `<a href="/myproject/groups">Groups</a><img src='/myproject/static/logo.svg'><form action="/myproject/login"></form><a href="//cdn.example.test/a"></a>`
	if got != want {
		t.Fatalf("prefixHTMLURLs() = %q; want %q", got, want)
	}
}
