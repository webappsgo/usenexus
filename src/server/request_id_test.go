package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestIDMiddlewareValidatesGeneratesAndPropagates(t *testing.T) {
	app := &App{}
	testCases := []struct {
		name        string
		headerName  string
		headerValue string
		wantValue   string
		generated   bool
	}{
		{name: "request ID", headerName: "X-Request-ID", headerValue: "550e8400-e29b-41d4-a716-446655440000", wantValue: "550e8400-e29b-41d4-a716-446655440000"},
		{name: "correlation ID", headerName: "X-Correlation-ID", headerValue: "550e8400-e29b-41d4-a716-446655440000", wantValue: "550e8400-e29b-41d4-a716-446655440000"},
		{name: "invalid request ID", headerName: "X-Request-ID", headerValue: "not-a-uuid", generated: true},
		{name: "missing request ID", generated: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			request := negotiatedTestRequest(http.MethodGet, "/", nil)
			if testCase.headerName != "" {
				request.Header.Set(testCase.headerName, testCase.headerValue)
			}
			response := httptest.NewRecorder()
			var contextualID string
			handler := app.requestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
				contextualID = RequestIDFromContext(request.Context())
			}))
			handler.ServeHTTP(response, request)
			requestID := response.Header().Get("X-Request-ID")
			if requestID == "" || contextualID != requestID {
				t.Fatalf("response ID %q differs from context ID %q", requestID, contextualID)
			}
			if testCase.generated {
				if !validRequestID(requestID) || requestID == testCase.headerValue {
					t.Fatalf("generated ID is invalid or reused input: %q", requestID)
				}
			} else if requestID != testCase.wantValue {
				t.Fatalf("request ID = %q, want %q", requestID, testCase.wantValue)
			}
		})
	}
}
