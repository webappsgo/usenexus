package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"time"

	graphqlapi "github.com/webappsgo/usenexus/src/graphql"
)

var graphQLPathParameter = regexp.MustCompile(`\{([^{}]+)\}`)

func (a *App) graphQLReadOperation(ctx context.Context, route string, arguments map[string]interface{}) (interface{}, error) {
	cfg := a.configSnapshot()
	path := route
	query := url.Values{}
	for _, match := range graphQLPathParameter.FindAllStringSubmatch(route, -1) {
		value, ok := arguments[match[1]]
		if !ok {
			return nil, graphqlapi.RESTError(http.StatusBadRequest, "invalid_argument", "A required route argument is missing.")
		}
		path = strings.Replace(path, match[0], url.PathEscape(fmt.Sprint(value)), 1)
		delete(arguments, match[1])
	}
	for name, value := range arguments {
		if value != nil {
			query.Set(name, fmt.Sprint(value))
		}
	}
	requestPath := "/api/" + cfg.Server.APIVersion + path
	if encoded := query.Encode(); encoded != "" {
		requestPath += "?" + encoded
	}
	request := httptest.NewRequest(http.MethodGet, requestPath, nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "usenexus-graphql")
	cleanContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	stop := context.AfterFunc(ctx, cancel)
	defer func() { stop(); cancel() }()
	request = request.WithContext(cleanContext)
	response := httptest.NewRecorder()
	a.routerSnapshot().ServeHTTP(response, request)
	var envelope map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		return nil, graphqlapi.RESTError(http.StatusInternalServerError, "invalid_rest_response", "The REST read returned an invalid JSON response.")
	}
	if data, ok := envelope["data"]; ok {
		return data, nil
	}
	status := response.Code
	if status < http.StatusBadRequest {
		status = http.StatusInternalServerError
	}
	code, message := "rest_error", "The REST read failed."
	if value, ok := envelope["error"].(string); ok && value != "" {
		code = value
	}
	if value, ok := envelope["message"].(string); ok && value != "" {
		message = value
	}
	if failure, ok := envelope["error"].(map[string]interface{}); ok {
		if value, ok := failure["code"].(string); ok && value != "" {
			code = value
		}
		if value, ok := failure["message"].(string); ok && value != "" {
			message = value
		}
	}
	return nil, graphqlapi.RESTError(status, code, message)
}
