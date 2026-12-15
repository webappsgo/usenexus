package httputil

import (
	"net/http/httptest"
	"testing"
)

func TestDetectClientType(t *testing.T) {
	tests := []struct {
		name string
		ua   string
		want ClientType
	}{
		{name: "empty user agent", want: ClientBrowser},
		{name: "missing user agent", ua: "", want: ClientBrowser},
		{name: "curl", ua: "curl/8.9.0", want: ClientHTTPTool},
		{name: "wget", ua: "Wget/1.21", want: ClientHTTPTool},
		{name: "httpie", ua: "HTTPie/3.2", want: ClientHTTPTool},
		{name: "python requests", ua: "python-requests/2.32", want: ClientHTTPTool},
		{name: "go http client", ua: "Go-http-client/1.1", want: ClientHTTPTool},
		{name: "postman", ua: "PostmanRuntime/7.43", want: ClientHTTPTool},
		{name: "project cli", ua: "usenexus-cli/1.0", want: ClientOurCLI},
		{name: "text browser", ua: "Lynx/2.9", want: ClientTextBrowser},
		{name: "terminal browser", ua: "Carbonyl/0.0.1", want: ClientTextBrowser},
		{name: "browser", ua: "Mozilla/5.0 Chrome/130", want: ClientBrowser},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("User-Agent", test.ua)
			if got := DetectClientType(r); got != test.want {
				t.Fatalf("DetectClientType() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestResponseFormatPriority(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		ua     string
		accept string
		api    bool
		want   string
	}{
		{name: "api text suffix wins", path: "/api/v1/groups.txt", accept: "application/json", api: true, want: "text"},
		{name: "api json beats curl", path: "/api/v1/groups", ua: "curl/8.9", accept: "application/json", api: true, want: "json"},
		{name: "api plain text", path: "/api/v1/groups", accept: "text/plain", api: true, want: "text"},
		{name: "api curl default", path: "/api/v1/groups", ua: "curl/8.9", api: true, want: "text"},
		{name: "api browser default", path: "/api/v1/groups", ua: "Mozilla/5.0", api: true, want: "json"},
		{name: "frontend json priority", path: "/groups", accept: "application/json, text/html", want: "json"},
		{name: "frontend html before plain", path: "/groups", accept: "text/html, text/plain", want: "html"},
		{name: "frontend plain", path: "/groups", accept: "text/plain", want: "text"},
		{name: "frontend explicit HTML beats CLI", path: "/groups", ua: "usenexus-cli/1.0", accept: "text/html", want: "html"},
		{name: "frontend explicit plain beats CLI", path: "/groups", ua: "usenexus-cli/1.0", accept: "text/plain", want: "text"},
		{name: "frontend curl default", path: "/groups", ua: "curl/8.9", want: "text"},
		{name: "frontend CLI default", path: "/groups", ua: "usenexus-cli/1.0", want: "json"},
		{name: "frontend browser default", path: "/groups", ua: "Mozilla/5.0", want: "html"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", test.path, nil)
			r.Header.Set("User-Agent", test.ua)
			r.Header.Set("Accept", test.accept)
			got := FrontendResponseFormat(r)
			if test.api {
				got = APIResponseFormat(r)
			}
			if got != test.want {
				t.Fatalf("format = %q, want %q", got, test.want)
			}
		})
	}
}
