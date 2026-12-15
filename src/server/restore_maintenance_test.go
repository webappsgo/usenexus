package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRestoreMaintenanceGatesTrafficAndReportsHealth(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.SetRestoreMaintenanceMode(true)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"status":"maintenance"`) {
		t.Fatalf("maintenance health response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/info", nil)
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"error":"MAINTENANCE"`) || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("maintenance API response = %d %#v %s", response.Code, response.Header(), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "MAINTENANCE") {
		t.Fatalf("maintenance HTML health response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `http-equiv="refresh"`) {
		t.Fatalf("maintenance page response = %d %s", response.Code, response.Body.String())
	}
}

func TestQueueRestoreRequiresRuntimeAndAllowsOnlyOnePendingJob(t *testing.T) {
	app := &App{}
	job := RestoreJob(func(context.Context) error { return nil })
	if app.QueueRestore(job) {
		t.Fatal("restore queued without a runtime shutdown channel")
	}
	signal := make(chan RestoreJob, 1)
	app.SetRestoreSignal(signal)
	if !app.QueueRestore(job) {
		t.Fatal("restore was not queued with a runtime shutdown channel")
	}
	if got := <-signal; got == nil {
		t.Fatal("runtime received a nil restore job")
	}
	if app.QueueRestore(job) {
		t.Fatal("second pending restore was accepted")
	}
}

func TestRestoreHealthEndpointRecognition(t *testing.T) {
	for _, path := range []string{"/server/healthz", "/healthz", "/api/healthz", "/api/v1/server/healthz", "/api/v1/server/healthz.txt"} {
		if !isRestoreHealthEndpoint(path, "v1") {
			t.Errorf("health endpoint %q was gated during maintenance", path)
		}
	}
	for _, path := range []string{"/", "/api/v1/server/info", "/server/administration"} {
		if isRestoreHealthEndpoint(path, "v1") {
			t.Errorf("non-health endpoint %q was allowed during maintenance", path)
		}
	}
}
