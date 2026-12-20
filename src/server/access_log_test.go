package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestAccessLogRecordsResponseAndRedactsCredentialPaths(t *testing.T) {
	var output bytes.Buffer
	app := New(config.Default(), nil, slog.New(slog.NewJSONHandler(&output, nil)), "", "", nil)
	handler := app.accessLogMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write([]byte("created"))
	}))
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/auth/reset/secret-reset-value?token=hidden", nil)
	request.Header.Set("Referer", "https://example.test/reset?token=hidden")
	request.Header.Set("User-Agent", "test-agent")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	logLine := output.String()
	for _, expected := range []string{`"category":"access"`, `"status":201`, `"bytes":7`, `"path":"/server/auth/reset/[redacted]"`, `"request_id":""`} {
		if !strings.Contains(logLine, expected) {
			t.Errorf("access log missing %s: %s", expected, logLine)
		}
	}
	if strings.Contains(logLine, "secret-reset-value") || strings.Contains(logLine, "token=hidden") {
		t.Fatalf("access log exposed a URL credential: %s", logLine)
	}
}

func TestDebugBodyLoggingIsBoundedAndRedactsSensitiveFields(t *testing.T) {
	var output bytes.Buffer
	cfg := config.Default()
	cfg.Server.DebugEnabled = true
	cfg.Debug.LogBodies = true
	cfg.Debug.MaxBodyLogSize = "1KB"
	app := New(cfg, nil, slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})), "", "", nil)
	request := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"password":"password-value","message":"hello"}`))
	request.Header.Set("Content-Type", "application/json")
	handler := app.accessLogMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"token":"response-token","result":"ok"}`))
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	logLine := output.String()
	for _, expected := range []string{"debug HTTP bodies", "hello", "[REDACTED]"} {
		if !strings.Contains(logLine, expected) {
			t.Errorf("debug body log missing %q: %s", expected, logLine)
		}
	}
	if strings.Contains(logLine, "password-value") || strings.Contains(logLine, "response-token") {
		t.Fatalf("debug body log exposed sensitive JSON fields: %s", logLine)
	}
}

func TestDebugBodyLoggingOmitsOversizedBodies(t *testing.T) {
	var output bytes.Buffer
	cfg := config.Default()
	cfg.Server.DebugEnabled = true
	cfg.Debug.LogBodies = true
	cfg.Debug.MaxBodyLogSize = "4"
	app := New(cfg, nil, slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})), "", "", nil)
	request := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader("too large request"))
	request.Header.Set("Content-Type", "text/plain")
	handler := app.accessLogMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("too large response"))
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !strings.Contains(output.String(), "[omitted: body exceeds configured limit]") || strings.Contains(output.String(), "too large") {
		t.Fatalf("oversized body was not omitted: %s", output.String())
	}
}

func TestDebugHeadersRedactAuthenticationCookiesAndConfiguredSecrets(t *testing.T) {
	got := debugHeaders(http.Header{
		"Authorization": {"Bearer operator-token"},
		"Cookie":        {"session=session-secret"},
		"X-Service":     {"configured-secret"},
		"Accept":        {"text/html"},
	}, []string{"configured-secret"})
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"operator-token", "session-secret", "configured-secret"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("debug headers leaked %q: %s", forbidden, encoded)
		}
	}
	for _, required := range []string{"[REDACTED]", "text/html"} {
		if !strings.Contains(string(encoded), required) {
			t.Fatalf("debug headers omitted %q: %s", required, encoded)
		}
	}
}

func TestAccessResponseWriterOptionalHTTPInterfaces(t *testing.T) {
	underlying := httptest.NewRecorder()
	writer := &accessResponseWriter{ResponseWriter: underlying}
	if writer.Unwrap() != underlying {
		t.Fatal("Unwrap did not return the underlying response writer")
	}
	if n, err := writer.Write([]byte("ok")); err != nil || n != 2 || writer.status != http.StatusOK || writer.bytes != 2 {
		t.Fatalf("Write = (%d, %v), status=%d, bytes=%d", n, err, writer.status, writer.bytes)
	}
	writer.WriteHeader(http.StatusCreated)
	if writer.status != http.StatusOK || underlying.Code != http.StatusOK {
		t.Fatalf("second WriteHeader changed status: wrapped=%d underlying=%d", writer.status, underlying.Code)
	}
	writer.Flush()
	if got := writer.Push("/asset", nil); got != http.ErrNotSupported {
		t.Fatalf("unsupported push error = %v", got)
	}
	if connection, buffered, err := writer.Hijack(); err == nil {
		if connection != nil {
			_ = connection.Close()
		}
		if buffered != nil {
			_ = buffered.Flush()
		}
		t.Fatal("response recorder unexpectedly supports hijacking")
	}
}

func TestAccessResponseWriterFlushCommitsSuccessfulStatus(t *testing.T) {
	underlying := httptest.NewRecorder()
	writer := &accessResponseWriter{ResponseWriter: underlying}
	writer.Flush()
	if writer.status != http.StatusOK || underlying.Code != http.StatusOK {
		t.Fatalf("Flush did not commit successful status: wrapped=%d underlying=%d", writer.status, underlying.Code)
	}
}

func TestSafeBrandingSVGRejectsActiveAndExternalContent(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want bool
	}{
		{name: "valid", data: `<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>`, want: true},
		{name: "wrong root", data: `<html/>`},
		{name: "malformed", data: `<svg>`},
		{name: "script", data: `<svg><script>alert(1)</script></svg>`},
		{name: "foreign object", data: `<svg><foreignObject><div/></foreignObject></svg>`},
		{name: "event handler", data: `<svg onload="alert(1)"/>`},
		{name: "external href", data: `<svg><image href="https://evil.test/x.svg"/></svg>`},
		{name: "fragment href", data: `<svg><use href="#icon"/></svg>`, want: true},
		{name: "data image href", data: `<svg><image href="data:image/png;base64,AAAA"/></svg>`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isSafeBrandingSVG([]byte(test.data)); got != test.want {
				t.Fatalf("isSafeBrandingSVG(%q) = %t, want %t", test.data, got, test.want)
			}
		})
	}
}

func TestAccessLogSuppressesSuccessfulHealthChecksOnly(t *testing.T) {
	var output bytes.Buffer
	app := New(config.Default(), nil, slog.New(slog.NewJSONHandler(&output, nil)), "", "", nil)
	output.Reset()
	for _, test := range []struct {
		path   string
		status int
		logged bool
	}{{"/api/v1/server/healthz", http.StatusOK, false}, {"/server/healthz", http.StatusServiceUnavailable, true}} {
		handler := app.accessLogMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(test.status)
		}))
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if got := output.Len() > 0; got != test.logged {
			t.Errorf("%s status %d logged=%t, want %t", test.path, test.status, got, test.logged)
		}
		output.Reset()
	}
}

func TestSafeAccessPathRedactsKnownCredentialSegments(t *testing.T) {
	got := safeAccessPath("/server/auth/verify/secret/adm_sensitive/own_private")
	if got != "/server/auth/verify/[redacted]/[redacted]/[redacted]" {
		t.Fatalf("redacted path = %q", got)
	}
	if strings.Contains(safeAccessReferer("https://user:pass@example.test/path?token=private#fragment"), "private") {
		t.Fatal("safe referer retained credentials or query data")
	}
}
