package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestSubmissionGuardCoalescesConcurrentFormPostsAndReplaysResponse(t *testing.T) {
	app := &App{Config: config.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		http.SetCookie(w, &http.Cookie{Name: "result", Value: "saved"})
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "/settings")
	})
	handler := (&submissionGuard{}).Middleware(app, next)
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("name=usenexus"))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: "browser-proof"})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			responses <- response
		}()
		if calls.Load() == 0 {
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("first form submission did not start")
			}
		}
	}
	select {
	case response := <-responses:
		t.Fatalf("duplicate completed before the first response was released: %d", response.Code)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	first, second := <-responses, <-responses
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1", calls.Load())
	}
	if first.Code != http.StatusSeeOther || second.Code != first.Code || first.Body.String() != second.Body.String() {
		t.Fatalf("responses differ: first=%d %q second=%d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if first.Header().Get("Location") != second.Header().Get("Location") || first.Header().Get("Set-Cookie") != second.Header().Get("Set-Cookie") {
		t.Fatalf("response headers differ: first=%v second=%v", first.Header(), second.Header())
	}
}

func TestSubmissionGuardSeparatesDifferentBodies(t *testing.T) {
	app := &App{Config: config.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var calls atomic.Int32
	handler := (&submissionGuard{}).Middleware(app, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusSeeOther)
	}))
	for _, body := range []string{"name=first", "name=second"} {
		request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: "browser-proof"})
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2 for different bodies", calls.Load())
	}
}

func TestSubmissionGuardAllowsFormResubmissionAfterResponse(t *testing.T) {
	app := &App{Config: config.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var calls atomic.Int32
	handler := (&submissionGuard{}).Middleware(app, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusSeeOther)
	}))
	for range 2 {
		request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("name=same"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: "browser-proof"})
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2 after completed submissions", calls.Load())
	}
}

func TestSubmissionGuardLeavesJSONPostsToTheirHandlers(t *testing.T) {
	app := &App{Config: config.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var calls atomic.Int32
	handler := (&submissionGuard{}).Middleware(app, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	for range 2 {
		request := httptest.NewRequest(http.MethodPost, "/api/action", strings.NewReader(`{"action":"retry"}`))
		request.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2 for JSON API posts", calls.Load())
	}
}
