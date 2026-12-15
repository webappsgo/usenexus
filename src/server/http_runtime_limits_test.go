package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestHTTPRuntimeLimitsRejectOversizeAndExcessRequests(t *testing.T) {
	activeLimit := 1
	cfg := config.Default()
	cfg.Server.Limits.MaxActiveRequests = &activeLimit
	cfg.Server.Limits.MaxBodySize = "4"
	app := &App{Config: cfg}
	handler := app.httpRuntimeLimitsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			if _, ok := err.(*http.MaxBytesError); ok {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "unable to read request body", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	tooLarge := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/body", strings.NewReader("12345"))
	request.ContentLength = 5
	handler.ServeHTTP(tooLarge, request)
	if tooLarge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize request status = %d; want 413", tooLarge.Code)
	}
	chunked := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/body", strings.NewReader("12345"))
	request.ContentLength = -1
	handler.ServeHTTP(chunked, request)
	if chunked.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize request status = %d; want 413", chunked.Code)
	}

	app.activeRequests.Store(1)
	busy := httptest.NewRecorder()
	handler.ServeHTTP(busy, httptest.NewRequest(http.MethodGet, "/", nil))
	if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") != "1" {
		t.Fatalf("busy request = %d Retry-After %q; want 503 and 1", busy.Code, busy.Header().Get("Retry-After"))
	}
	app.activeRequests.Store(0)
}

func TestResponseCompressionUsesCurrentConfiguration(t *testing.T) {
	cfg := config.Default()
	app := &App{Config: cfg}
	handler := app.responseCompressionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, strings.Repeat("compressible content ", 40))
	}))
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q; want gzip", response.Header().Get("Content-Encoding"))
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || len(decoded) == 0 {
		t.Fatalf("decompressed response length = %d, read error = %v, close error = %v", len(decoded), readErr, closeErr)
	}
}
