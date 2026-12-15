package httputil

import (
	"net/http"
	"strings"
)

// ClientType identifies the rendering capabilities of an HTTP client.
type ClientType string

const (
	ClientBrowser     ClientType = "browser"
	ClientOurCLI      ClientType = "cli"
	ClientTextBrowser ClientType = "text-browser"
	ClientHTTPTool    ClientType = "http-tool"
)

// DetectClientType classifies clients by their User-Agent string.
func DetectClientType(r *http.Request) ClientType {
	ua := strings.ToLower(strings.TrimSpace(r.UserAgent()))
	if strings.HasPrefix(ua, "usenexus-cli/") {
		return ClientOurCLI
	}
	for _, marker := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(ua, marker) {
			return ClientTextBrowser
		}
	}
	for _, marker := range []string{
		"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
		"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
		"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
		"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
		"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/",
		"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
	} {
		if strings.Contains(ua, marker) {
			return ClientHTTPTool
		}
	}
	if ua == "" {
		return ClientBrowser
	}
	return ClientBrowser
}

// APIResponseFormat returns json or text using the API route priority rules.
func APIResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text"
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") {
		return "json"
	}
	if strings.Contains(accept, "text/plain") {
		return "text"
	}
	if kind := DetectClientType(r); kind == ClientHTTPTool || kind == ClientTextBrowser {
		return "text"
	}
	return "json"
}

// FrontendResponseFormat returns json, html, or text using frontend priority rules.
func FrontendResponseFormat(r *http.Request) string {
	accept := strings.ToLower(r.Header.Get("Accept"))
	switch {
	case strings.Contains(accept, "application/json"):
		return "json"
	case strings.Contains(accept, "text/html"):
		return "html"
	case strings.Contains(accept, "text/plain"):
		return "text"
	}
	switch DetectClientType(r) {
	case ClientOurCLI:
		return "json"
	case ClientHTTPTool:
		return "text"
	}
	return "html"
}
