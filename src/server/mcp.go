package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	swaggerapi "github.com/webappsgo/usenexus/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

func isMCPRoute(path, version string) bool {
	return path == "/api/"+version+"/server/mcp" || path == "/api/mcp" || path == "/mcp"
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Meta    map[string]any  `json:"_meta"`
}

type mcpParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
	Meta      map[string]any `json:"_meta"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Path        string         `json:"-"`
	Method      string         `json:"-"`
	Operation   map[string]any `json:"-"`
}

func (a *App) mcp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "Use POST for MCP requests."})
		return
	}
	if !a.validMCPOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FORBIDDEN", "message": "The request Origin is not allowed."})
		return
	}
	scope, operator, ok := a.authenticateMCP(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		a.writeMCPError(w, http.StatusUnauthorized, nil, -32001, "Bearer authentication is required.", nil)
		return
	}
	request, err := readMCPRequest(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "BAD_REQUEST", "message": "A valid JSON-RPC request is required."})
		return
	}
	protocolHeader := r.Header.Get("MCP-Protocol-Version")
	if request.Method == "initialize" || (protocolHeader != "" && protocolHeader != mcpProtocolVersion) {
		a.writeMCPError(w, http.StatusBadRequest, request.ID, -32002, "UnsupportedProtocolVersionError", map[string]any{"supportedVersions": []string{mcpProtocolVersion}})
		return
	}
	params, err := decodeMCPParams(request.Params)
	if err != nil || request.JSONRPC != "2.0" || len(request.ID) == 0 || !mcpHeadersMatch(r, request, params) {
		a.writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
		return
	}
	if r.Header.Get("Mcp-Method") != request.Method {
		a.writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
		return
	}
	switch request.Method {
	case "ping":
		a.writeMCPResult(w, request.ID, map[string]any{})
	case "tools/list":
		tools, err := a.mcpTools(r, scope, operator)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		publicTools := make([]mcpTool, 0, len(tools))
		for _, tool := range tools {
			publicTools = append(publicTools, mcpTool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema, Annotations: tool.Annotations})
		}
		a.writeMCPResult(w, request.ID, map[string]any{"tools": publicTools})
	case "tools/call":
		tool, found, err := a.mcpToolByName(r, params.Name, scope, operator)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !found {
			a.writeMCPError(w, http.StatusNotFound, request.ID, -32602, "Tool not found or not permitted.", nil)
			return
		}
		response, status, dispatchErr := a.dispatchMCPTool(r, tool, params.Arguments)
		if dispatchErr != nil {
			a.writeMCPError(w, http.StatusBadRequest, request.ID, -32602, dispatchErr.Error(), nil)
			return
		}
		a.writeMCPResult(w, request.ID, map[string]any{"content": []map[string]string{{"type": "text", "text": response}}, "isError": status < 200 || status >= 300})
	default:
		a.writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found", nil)
	}
}

func readMCPRequest(w http.ResponseWriter, r *http.Request) (mcpRequest, error) {
	var request mcpRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&request)
	if err != nil {
		return request, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return request, fmt.Errorf("MCP request must contain one JSON object")
	}
	return request, nil
}

func decodeMCPParams(raw json.RawMessage) (mcpParams, error) {
	var params mcpParams
	err := json.Unmarshal(raw, &params)
	return params, err
}

func mcpProtocolHeaderVersion(request mcpRequest) string {
	if value, ok := request.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok {
		return value
	}
	params, err := decodeMCPParams(request.Params)
	if err == nil {
		if value, ok := params.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok {
			return value
		}
	}
	return ""
}

func mcpHeadersMatch(r *http.Request, request mcpRequest, params mcpParams) bool {
	if r.Header.Get("MCP-Protocol-Version") == "" || r.Header.Get("MCP-Protocol-Version") != mcpProtocolHeaderVersion(request) || r.Header.Get("Mcp-Method") == "" {
		return false
	}
	if request.Method != "tools/call" && request.Method != "resources/read" && request.Method != "prompts/get" {
		return true
	}
	name := params.Name
	if request.Method == "resources/read" {
		var resource struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(request.Params, &resource) == nil {
			name = resource.URI
		}
	}
	header := r.Header.Get("Mcp-Name")
	if strings.HasPrefix(header, "=?base64?") && strings.HasSuffix(header, "?=") {
		encoded := strings.TrimSuffix(strings.TrimPrefix(header, "=?base64?"), "?=")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return false
		}
		header = string(decoded)
	}
	return header != "" && header == name
}

func (a *App) authenticateMCP(r *http.Request) (string, bool, bool) {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return "", false, false
	}
	if strings.HasPrefix(fields[1], "adm_") {
		_, token, ok := a.adminAPIIdentity(r)
		return token.Scope, true, ok && token.Scope != "agent"
	}
	if strings.HasPrefix(fields[1], "org_") {
		if a.Store == nil || len(fields[1]) > 128 {
			return "", false, false
		}
		token, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
		if err != nil || token.Scope == "agent" || a.Store.TouchOrganizationAPIToken(r.Context(), token.TokenHash, time.Now()) != nil {
			return "", false, false
		}
		return token.Scope, false, true
	}
	if !strings.HasPrefix(fields[1], "usr_") || a.Store == nil {
		return "", false, false
	}
	request := r.Clone(r.Context())
	request.Header = r.Header.Clone()
	request.Header.Del("Cookie")
	request = request.WithContext(contextWithMCPSource(request.Context()))
	if _, _, ok := a.currentUser(request); !ok {
		return "", false, false
	}
	token, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
	if err != nil || token.Scope == "agent" {
		return "", false, false
	}
	return token.Scope, false, true
}

func (a *App) validMCPOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return false
	}
	requestedOrigin := normalizeOrigin(parsed)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if a.isTrustedPeer(r) {
		scheme = forwardedScheme(r)
	}
	if requestedOrigin == normalizeOrigin(&url.URL{Scheme: scheme, Host: r.Host}) {
		return true
	}
	if fqdn := strings.TrimSpace(a.configSnapshot().Server.FQDN); fqdn != "" && requestedOrigin == normalizeOrigin(&url.URL{Scheme: scheme, Host: fqdn}) {
		return true
	}
	if publicURL := a.BuildURL(r, ""); publicURL != "" {
		if configured, err := url.Parse(publicURL); err == nil && requestedOrigin == normalizeOrigin(configured) {
			return true
		}
	}
	for _, domain := range domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode) {
		if requestedOrigin == "https://"+strings.ToLower(domain) {
			return true
		}
	}
	if requestedOrigin == a.trustedProxyLearnedOrigin(r) {
		return true
	}
	for _, configuredOrigin := range strings.Split(a.configSnapshot().Web.CORS, ",") {
		configuredOrigin = strings.TrimSpace(configuredOrigin)
		if configuredOrigin == "" || configuredOrigin == "*" {
			continue
		}
		configured, err := url.Parse(configuredOrigin)
		if err == nil && configured.Scheme != "" && configured.Host != "" && configured.User == nil && configured.Path == "" && configured.RawQuery == "" && configured.Fragment == "" && requestedOrigin == normalizeOrigin(configured) {
			return true
		}
	}
	return false
}

func normalizeOrigin(origin *url.URL) string {
	if origin == nil {
		return ""
	}
	scheme := strings.ToLower(origin.Scheme)
	host := strings.ToLower(origin.Host)
	switch scheme {
	case "http":
		host = strings.TrimSuffix(host, ":80")
	case "https":
		host = strings.TrimSuffix(host, ":443")
	}
	return scheme + "://" + host
}

func (a *App) mcpTools(r *http.Request, scope string, operator bool) ([]mcpTool, error) {
	orgSlug := ""
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], "org_") {
		token, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
		if err != nil || token.Scope == "agent" {
			return nil, nil
		}
		orgSlug = token.OrgSlug
	}
	document, err := swaggerapi.Spec(swaggerapi.Config{APIVersion: a.configSnapshot().Server.APIVersion, AdminPath: a.configSnapshot().Server.AdminPath, AdminSessionCookie: a.adminSessionCookieName(), UserSessionCookie: a.userSessionCookieName()})
	if err != nil {
		return nil, err
	}
	paths, _ := document["paths"].(map[string]any)
	registered := make(map[string]map[string]struct{})
	prefix := "/api/" + a.configSnapshot().Server.APIVersion
	if err := chi.Walk(a.routerSnapshot(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		path := ""
		switch {
		case route == prefix:
			path = "/"
		case strings.HasPrefix(route, prefix+"/"):
			path = strings.TrimPrefix(route, prefix)
		case route == "/api/autodiscover":
			path = route
		default:
			return nil
		}
		method = strings.ToLower(method)
		if registered[method] == nil {
			registered[method] = make(map[string]struct{})
		}
		registered[method][path] = struct{}{}
		return nil
	}); err != nil {
		return nil, err
	}
	tools := make([]mcpTool, 0)
	for path, rawOperations := range paths {
		if orgSlug != "" && !mcpOrgPathForToken(path) {
			continue
		}
		operations, _ := rawOperations.(map[string]any)
		for method, rawOperation := range operations {
			if method == "parameters" {
				continue
			}
			operation, _ := rawOperation.(map[string]any)
			if _, mounted := registered[method][path]; !mounted || path == "/server/mcp" || mcpNeverTool(path) || !mcpScopeAllows(path, method, operation, scope, operator, a.configSnapshot().Server.AdminPath) {
				continue
			}
			if orgSlug != "" && !orgTokenScopeAllows(scope, strings.ToUpper(method), "/api/"+a.configSnapshot().Server.APIVersion+"/orgs/"+orgSlug+strings.TrimPrefix(path, "/orgs/{slug}"), a.configSnapshot().Server.APIVersion) {
				continue
			}
			name, _ := operation["operationId"].(string)
			if name == "" {
				continue
			}
			description, _ := operation["description"].(string)
			if description == "" {
				description, _ = operation["summary"].(string)
			}
			inputSchema := mcpInputSchema(operation)
			if orgSlug != "" {
				if properties, ok := inputSchema["properties"].(map[string]any); ok {
					if pathGroup, ok := properties["path"].(map[string]any); ok {
						if pathProperties, ok := pathGroup["properties"].(map[string]any); ok {
							pathProperties["slug"] = map[string]any{"type": "string", "enum": []string{orgSlug}, "const": orgSlug, "description": "This token's organization."}
						}
					}
				}
			}
			tool := mcpTool{Name: name, Description: description, InputSchema: inputSchema, Path: path, Method: strings.ToUpper(method), Operation: operation, Annotations: mcpMethodAnnotations(method)}
			tools = append(tools, tool)
		}
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

func mcpOrgPathForToken(path string) bool {
	prefix := "/orgs/{slug}"
	return (path == prefix || strings.HasPrefix(path, prefix+"/")) && !strings.Contains(strings.ToLower(path), "token") && !strings.Contains(strings.ToLower(path), "secret")
}

func mcpNeverTool(path string) bool {
	path = strings.ToLower(path)
	if strings.HasPrefix(path, "/server/preferences/") || path == "/server/preferences" {
		return true
	}
	for _, sensitive := range []string{"/auth/", "login", "logout", "register", "password", "2fa", "totp", "oauth", "token", "secret", "recovery", "passkey", "credential"} {
		if strings.Contains(path, sensitive) {
			return true
		}
	}
	return false
}

func mcpScopeAllows(path, method string, operation map[string]any, scope string, operator bool, adminPath string) bool {
	adminRoute := strings.HasPrefix(path, "/server/"+adminPath+"/")
	if (adminRoute || mcpOperatorOnly(operation)) && !operator {
		return false
	}
	if scope == "global" {
		return true
	}
	method = strings.ToUpper(method)
	if scope == "read" {
		return method == http.MethodGet
	}
	if scope == "read-write" {
		return method != http.MethodDelete && !adminRoute
	}
	return false
}

func mcpOperatorOnly(operation map[string]any) bool {
	security, _ := operation["security"].([]any)
	if len(security) == 0 {
		return false
	}
	for _, rawRequirement := range security {
		requirement, _ := rawRequirement.(map[string]any)
		if _, hasUser := requirement["userBearer"]; hasUser {
			return false
		}
	}
	for _, rawRequirement := range security {
		requirement, _ := rawRequirement.(map[string]any)
		if _, hasAdmin := requirement["adminBearer"]; hasAdmin {
			return true
		}
		if _, hasSession := requirement["adminSession"]; hasSession {
			return true
		}
	}
	return false
}

func mcpMethodAnnotations(method string) map[string]any {
	annotations := map[string]any{"readOnlyHint": method == http.MethodGet, "destructiveHint": method == http.MethodDelete, "idempotentHint": method == http.MethodPut || method == http.MethodDelete}
	return annotations
}

func mcpInputSchema(operation map[string]any) map[string]any {
	properties := map[string]any{"path": map[string]any{"type": "object", "properties": map[string]any{}}, "query": map[string]any{"type": "object", "properties": map[string]any{}}}
	required := make([]string, 0)
	if parameters, ok := operation["parameters"].([]any); ok {
		for _, raw := range parameters {
			parameter, _ := raw.(map[string]any)
			name, _ := parameter["name"].(string)
			location, _ := parameter["in"].(string)
			if name == "" || (location != "path" && location != "query") {
				continue
			}
			schema, _ := parameter["schema"].(map[string]any)
			group := "query"
			if location == "path" {
				group = "path"
			}
			groupValue := properties[group].(map[string]any)
			groupProperties := groupValue["properties"].(map[string]any)
			groupProperties[name] = schema
			if parameter["required"] == true {
				groupRequired, _ := groupValue["required"].([]string)
				groupValue["required"] = append(groupRequired, name)
				if !containsString(required, group) {
					required = append(required, group)
				}
			}
		}
	}
	if body, ok := operation["requestBody"].(map[string]any); ok {
		content, _ := body["content"].(map[string]any)
		jsonBody, _ := content["application/json"].(map[string]any)
		if schema, ok := jsonBody["schema"].(map[string]any); ok {
			properties["body"] = schema
			if body["required"] == true {
				required = append(required, "body")
			}
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func (a *App) mcpToolByName(r *http.Request, name, scope string, operator bool) (mcpTool, bool, error) {
	tools, err := a.mcpTools(r, scope, operator)
	if err != nil {
		return mcpTool{}, false, err
	}
	for _, tool := range tools {
		if tool.Name == name {
			return tool, true, nil
		}
	}
	return mcpTool{}, false, nil
}

var mcpParameterPattern = regexp.MustCompile(`\{([^{}]+)\}`)

func (a *App) dispatchMCPTool(r *http.Request, tool mcpTool, arguments map[string]any) (string, int, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	pathValues, _ := arguments["path"].(map[string]any)
	queryValues, _ := arguments["query"].(map[string]any)
	path := mcpParameterPattern.ReplaceAllStringFunc(tool.Path, func(segment string) string {
		key := strings.TrimSuffix(strings.TrimPrefix(segment, "{"), "}")
		value, exists := pathValues[key]
		if !exists {
			return segment
		}
		valueText := fmt.Sprint(value)
		if strings.ContainsAny(valueText, "/\\?#\x00\r\n\t") {
			return segment
		}
		return url.PathEscape(valueText)
	})
	if strings.Contains(path, "{") {
		return "", 0, fmt.Errorf("required path arguments are missing")
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], "org_") {
		token, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
		ownedPrefix := "/orgs/" + token.OrgSlug
		if err != nil || !strings.HasPrefix(path, ownedPrefix) || (len(path) > len(ownedPrefix) && path[len(ownedPrefix)] != '/') {
			return "", http.StatusForbidden, fmt.Errorf("organization token cannot access this operation")
		}
	}
	values := url.Values{}
	for key, value := range queryValues {
		for _, item := range mcpStringValues(value) {
			values.Add(key, item)
		}
	}
	endpoint := path
	if path == "/" {
		endpoint = "/api/" + a.configSnapshot().Server.APIVersion
	} else if !strings.HasPrefix(path, "/api/") {
		endpoint = "/api/" + a.configSnapshot().Server.APIVersion + path
	}
	if len(values) > 0 {
		endpoint += "?" + values.Encode()
	}
	var body io.Reader
	if value, exists := arguments["body"]; exists {
		encoded, err := json.Marshal(value)
		if err != nil {
			return "", 0, err
		}
		body = bytes.NewReader(encoded)
	}
	request := r.Clone(contextWithMCPSource(r.Context()))
	request.Method = tool.Method
	request.URL, _ = url.Parse(endpoint)
	request.RequestURI = endpoint
	if body == nil {
		request.Body = http.NoBody
	} else {
		request.Body = io.NopCloser(body)
	}
	request.Header = r.Header.Clone()
	request.Header.Del("Cookie")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := &mcpResponseWriter{header: make(http.Header)}
	a.Handler().ServeHTTP(response, request)
	return response.body.String(), response.status, nil
}

func mcpStringValues(value any) []string {
	if values, ok := value.([]any); ok {
		result := make([]string, 0, len(values))
		for _, item := range values {
			result = append(result, fmt.Sprint(item))
		}
		return result
	}
	return []string{fmt.Sprint(value)}
}

type mcpResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *mcpResponseWriter) Header() http.Header { return w.header }
func (w *mcpResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *mcpResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func (a *App) writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (a *App) writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data any) {
	if data == nil {
		writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
		return
	}
	writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message, "data": data}})
}

func contextWithMCPSource(ctx context.Context) context.Context {
	return context.WithValue(ctx, auditSourceContextKey{}, "mcp")
}

type auditSourceContextKey struct{}
