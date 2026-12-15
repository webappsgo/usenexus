package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/common/httputil"
)

type capturedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newCapturedResponse() *capturedResponse {
	return &capturedResponse{header: make(http.Header), status: http.StatusOK}
}

func (a *App) apiTextFallbackMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) || isMCPRoute(r.URL.Path, a.configSnapshot().Server.APIVersion) || (r.Method != http.MethodGet && r.Method != http.MethodHead) || !isAPIPath(r.URL.Path, a.configSnapshot().Server.APIVersion) || httputil.APIResponseFormat(r) != "text" {
			next.ServeHTTP(w, r)
			return
		}
		capture := newCapturedResponse()
		next.ServeHTTP(capture, r)
		body := capture.body.Bytes()
		contentType := strings.ToLower(capture.header.Get("Content-Type"))
		transformed := false
		path := strings.TrimSuffix(r.URL.Path, ".txt")
		if strings.Contains(contentType, "application/json") {
			body = apiJSONToText(path, capture.status, body)
			capture.header.Set("Content-Type", "text/plain; charset=utf-8")
			transformed = true
		} else if capture.status >= 400 && !isHealthAPIPath(path) {
			body = apiStatusToText(capture.status)
			capture.header.Set("Content-Type", "text/plain; charset=utf-8")
			transformed = true
		}
		if transformed {
			capture.header.Del("Content-Length")
			capture.header.Del("ETag")
		}
		if !containsHeaderValue(capture.header.Values("Vary"), "Accept") {
			capture.header.Add("Vary", "Accept")
		}
		if !containsHeaderValue(capture.header.Values("Vary"), "User-Agent") {
			capture.header.Add("Vary", "User-Agent")
		}
		writeCapturedResponse(w, capture, body, r.Method != http.MethodHead)
	})
}

func (w *capturedResponse) Header() http.Header { return w.header }

func (w *capturedResponse) WriteHeader(status int) {
	if w.status == http.StatusOK && status != http.StatusOK {
		w.status = status
	}
}

func (w *capturedResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (a *App) contentNegotiationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) || isMCPRoute(r.URL.Path, a.configSnapshot().Server.APIVersion) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/locales/") {
			next.ServeHTTP(w, r)
			return
		}
		adminPage := a.isAdminPagePath(r.URL.Path)
		textBrowser := httputil.DetectClientType(r) == httputil.ClientTextBrowser

		request := r.Clone(r.Context())
		request.URL = newURLCopy(r.URL)
		apiPath := isAPIPath(request.URL.Path, a.configSnapshot().Server.APIVersion)
		format := "html"
		if apiPath {
			format = httputil.APIResponseFormat(request)
			if format == "text" && strings.HasSuffix(request.URL.Path, ".txt") {
				request.URL.Path = strings.TrimSuffix(request.URL.Path, ".txt")
			}
		} else if !adminPage {
			format = httputil.FrontendResponseFormat(request)
			if format == "json" {
				if request.URL.Path != "/healthz" || a.configSnapshot().Server.Healthz.Root.Enabled {
					request.URL.Path = a.pairedAPIPath(request.URL.Path)
					apiPath = true
				}
			}
		}

		capture := newCapturedResponse()
		next.ServeHTTP(capture, request)
		contentType := strings.ToLower(capture.header.Get("Content-Type"))
		body := capture.body.Bytes()
		transformed := false
		if capture.status < 300 || capture.status >= 400 {
			if apiPath && format == "text" && (strings.Contains(contentType, "application/json") || (capture.status >= 400 && !isHealthAPIPath(request.URL.Path))) {
				if strings.Contains(contentType, "application/json") {
					body = apiJSONToText(request.URL.Path, capture.status, body)
				} else if capture.status >= 400 {
					body = apiStatusToText(capture.status)
				}
				capture.header.Set("Content-Type", "text/plain; charset=utf-8")
				transformed = true
			}
			if !apiPath && format == "text" && strings.Contains(contentType, "text/html") {
				body = []byte(httputil.HTML2TextConverter(string(body), 80))
				capture.header.Set("Content-Type", "text/plain; charset=utf-8")
				transformed = true
			}
			if textBrowser && format == "html" && strings.Contains(contentType, "text/html") {
				body = []byte(httputil.NoJSHTML(string(body)))
				transformed = true
			}
		}
		if transformed {
			capture.header.Del("ETag")
			capture.header.Del("Content-Length")
		}
		vary := capture.header.Values("Vary")
		if !containsHeaderValue(vary, "Accept") {
			capture.header.Add("Vary", "Accept")
		}
		if !containsHeaderValue(vary, "User-Agent") {
			capture.header.Add("Vary", "User-Agent")
		}
		writeCapturedResponse(w, capture, body, r.Method != http.MethodHead)
	})
}

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	connection := r.Header.Get("Connection")
	if connection == "" {
		return true
	}
	for _, token := range strings.Split(connection, ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

func writeCapturedResponse(w http.ResponseWriter, capture *capturedResponse, body []byte, writeBody bool) {
	for name, values := range capture.header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(capture.status)
	if writeBody && capture.status != http.StatusNoContent && capture.status != http.StatusNotModified && capture.status >= 200 {
		_, _ = w.Write(body)
	}
}

func isAPIPath(path, version string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func isHealthAPIPath(path string) bool {
	return strings.HasSuffix(strings.TrimSuffix(path, ".txt"), "/server/healthz")
}

func containsHeaderValue(values []string, target string) bool {
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(item), target) {
				return true
			}
		}
	}
	return false
}

func (a *App) isAdminPagePath(path string) bool {
	return strings.HasPrefix(path, "/server/"+a.configSnapshot().Server.AdminPath+"/") || path == "/server/"+a.configSnapshot().Server.AdminPath
}

func (a *App) pairedAPIPath(path string) string {
	if path == "/" {
		return "/api/" + a.configSnapshot().Server.APIVersion
	}
	if path == "/healthz" || path == "/server/healthz" {
		return "/api/" + a.configSnapshot().Server.APIVersion + "/server/healthz"
	}
	return "/api/" + a.configSnapshot().Server.APIVersion + path
}

func newURLCopy(source *url.URL) *url.URL {
	copy := *source
	return &copy
}

type orderedField struct {
	name  string
	value any
}

type orderedObject []orderedField

func decodeOrderedValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			object := make(orderedObject, 0)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("JSON object key is %T", keyToken)
				}
				value, err := decodeOrderedValue(decoder)
				if err != nil {
					return nil, err
				}
				object = append(object, orderedField{name: key, value: value})
			}
			_, err := decoder.Token()
			return object, err
		case '[':
			array := make([]any, 0)
			for decoder.More() {
				value, err := decodeOrderedValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			_, err := decoder.Token()
			return array, err
		}
	}
	return token, nil
}

func orderedValue(object orderedObject, name string) (any, bool) {
	for _, field := range object {
		if field.name == name {
			return field.value, true
		}
	}
	return nil, false
}

func orderedString(object orderedObject, name string) string {
	value, _ := orderedValue(object, name)
	text, _ := value.(string)
	return text
}

func apiJSONToText(path string, status int, payload []byte) []byte {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	value, err := decodeOrderedValue(decoder)
	if err != nil {
		return append(bytes.TrimSpace(payload), '\n')
	}
	if strings.HasSuffix(path, "/server/healthz") {
		var lines []string
		flattenText(&lines, "", value)
		return []byte(strings.Join(lines, "\n") + "\n")
	}
	if status >= 400 {
		object, _ := value.(orderedObject)
		code := orderedString(object, "error")
		message := orderedString(object, "message")
		if code == "" {
			code = strconv.Itoa(status)
		}
		return []byte("ERROR: " + code + ": " + message + "\n")
	}
	root, _ := value.(orderedObject)
	if data, ok := orderedValue(root, "data"); ok {
		value = data
	}
	var lines []string
	switch typed := value.(type) {
	case []any:
		lines = append(lines, fmt.Sprintf("OK: %d items found", len(typed)))
		for i, item := range typed {
			if object, ok := item.(orderedObject); ok {
				if i > 0 {
					lines = append(lines, "")
				}
				flattenText(&lines, "", object)
				continue
			}
			lines = append(lines, fmt.Sprint(item))
		}
	case orderedObject:
		message := orderedString(root, "message")
		if message == "" {
			message = "Retrieved successfully"
		}
		lines = append(lines, "OK: "+message)
		flattenText(&lines, "", typed)
	case nil:
		message := orderedString(root, "message")
		if message == "" {
			message = "OK"
		}
		lines = append(lines, "OK: "+message)
	default:
		lines = append(lines, fmt.Sprint(typed))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func apiStatusToText(status int) []byte {
	code, message := "BAD_REQUEST", "The request could not be completed."
	switch status {
	case http.StatusUnauthorized:
		code, message = "UNAUTHORIZED", "Authentication is required."
	case http.StatusForbidden:
		code, message = "FORBIDDEN", "The request is not authorized."
	case http.StatusNotFound:
		code, message = "NOT_FOUND", "The requested resource was not found."
	case http.StatusMethodNotAllowed:
		code, message = "METHOD_NOT_ALLOWED", "The method is not allowed for this resource."
	case http.StatusTooManyRequests:
		code, message = "RATE_LIMITED", "Too many requests."
	default:
		if status >= http.StatusInternalServerError {
			code, message = "INTERNAL_ERROR", "The request could not be completed."
		}
	}
	return []byte("ERROR: " + code + ": " + message + "\n")
}

func flattenText(lines *[]string, prefix string, value any) {
	switch typed := value.(type) {
	case orderedObject:
		for _, field := range typed {
			if field.name == "ok" || field.name == "count" {
				continue
			}
			name := field.name
			if prefix != "" {
				name = prefix + "." + field.name
			}
			flattenText(lines, name, field.value)
		}
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			if _, complex := item.(orderedObject); complex {
				flattenText(lines, prefix, item)
				continue
			}
			values = append(values, fmt.Sprint(item))
		}
		if len(values) > 0 {
			*lines = append(*lines, prefix+": "+strings.Join(values, ", "))
		}
	default:
		*lines = append(*lines, prefix+": "+fmt.Sprint(typed))
	}
}
