package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
)

func negotiatedTestRequest(method, target string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, target, body)
	if strings.HasPrefix(target, "/") {
		request.Host = "localhost"
	}
	if strings.HasPrefix(target, "/api/") {
		request.Header.Set("Accept", "application/json")
	} else {
		request.Header.Set("Accept", "text/html")
	}
	return request
}
