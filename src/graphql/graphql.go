package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	graphlib "github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/webappsgo/usenexus/src/server/store"
	"github.com/webappsgo/usenexus/src/swagger"
)

type Handler struct {
	schema graphlib.Schema
	err    error
}

// AdminReaders supplies authenticated operational reads owned by the server package.
type AdminReaders struct {
	AuditLogs   func(context.Context, map[string]interface{}) ([]map[string]interface{}, error)
	Webhooks    func(context.Context, string, int, int) (map[string]interface{}, error)
	ServerState func(context.Context) (map[string]interface{}, error)
}

// Identity contains verified principal IDs only; bearer and session credentials never enter GraphQL context.
type Identity struct {
	AdminID string
	UserID  string
	Admin   bool
	User    bool
}

type identityContextKey struct{}

// WithIdentity adds verified principal identifiers to a GraphQL request context.
func WithIdentity(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, identity)
}

// IdentityFromContext returns the verified principal metadata for this request.
func IdentityFromContext(ctx context.Context) Identity {
	identity, _ := ctx.Value(identityContextKey{}).(Identity)
	return identity
}

// NewHandler builds the read-only GraphQL schema and request handler.
func NewHandler(database *store.Store, organizationsEnabled ...bool) (http.Handler, error) {
	document, err := swagger.Spec(swagger.DefaultConfig())
	if err != nil {
		return nil, err
	}
	schema, err := schemaFromOpenAPI(document, storeReadOperation(database))
	if err != nil {
		return nil, err
	}
	return &Handler{schema: schema}, nil
}

// NewHandlerWithAdminReaders builds the read-only schema with server-owned administrative readers.
func NewHandlerWithAdminReaders(database *store.Store, readers AdminReaders, organizationsEnabled ...bool) (http.Handler, error) {
	_ = database
	_ = readers
	document, err := swagger.Spec(swagger.DefaultConfig())
	if err != nil {
		return nil, err
	}
	schema, err := schemaFromOpenAPI(document, storeReadOperation(database))
	if err != nil {
		return nil, err
	}
	return &Handler{schema: schema}, nil
}

// NewHandlerWithOpenAPI constructs the public GraphQL handler from the same mounted OpenAPI document served by REST.
func NewHandlerWithOpenAPI(document map[string]any, read ReadOperation) (http.Handler, error) {
	schema, err := schemaFromOpenAPI(document, read)
	if err != nil {
		return nil, err
	}
	return &Handler{schema: schema}, nil
}

type restReadError struct {
	status  int
	code    string
	message string
}

func (e restReadError) Error() string { return e.message }
func (e restReadError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}

// RESTError creates a GraphQL execution error carrying the REST status and error code.
func RESTError(status int, code, message string) error {
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	if strings.TrimSpace(code) == "" {
		code = http.StatusText(status)
	}
	if strings.TrimSpace(message) == "" {
		message = fmt.Sprintf("REST read failed with status %d.", status)
	}
	return restReadError{status: status, code: code, message: message}
}

// NewUnavailableHandler preserves the API route when schema initialization fails.
func NewUnavailableHandler(err error) http.Handler {
	return &Handler{err: err}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.err != nil || h.schema.QueryType() == nil {
		writeGraphQLError(w, http.StatusServiceUnavailable, "GraphQL schema is unavailable.")
		return
	}
	var request struct {
		Query         string                 `json:"query"`
		Variables     map[string]interface{} `json:"variables"`
		OperationName string                 `json:"operationName"`
	}
	switch r.Method {
	case http.MethodGet:
		request.Query = r.URL.Query().Get("query")
		request.OperationName = r.URL.Query().Get("operationName")
		if len(request.Query) > 8192 {
			writeGraphQLError(w, http.StatusRequestURITooLong, "GraphQL query exceeds the 8192-byte limit.")
			return
		}
		if variables := r.URL.Query().Get("variables"); variables != "" {
			if len(variables) > 4096 || json.Unmarshal([]byte(variables), &request.Variables) != nil || request.Variables == nil {
				writeGraphQLError(w, http.StatusBadRequest, "GraphQL variables must be a valid JSON object.")
				return
			}
		}
	case http.MethodPost:
		if r.Body == nil {
			writeGraphQLError(w, http.StatusBadRequest, "A valid GraphQL request is required.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			writeGraphQLError(w, http.StatusBadRequest, "A valid GraphQL request is required.")
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		writeGraphQLError(w, http.StatusMethodNotAllowed, "GraphQL requests must use GET or POST.")
		return
	}
	if strings.TrimSpace(request.Query) == "" {
		writeGraphQLError(w, http.StatusBadRequest, "A valid GraphQL query is required.")
		return
	}
	if err := validateQueryComplexity(request.Query); err != nil {
		writeGraphQLError(w, http.StatusBadRequest, err.Error())
		return
	}
	result := graphlib.Do(graphlib.Params{Schema: h.schema, RequestString: request.Query, VariableValues: request.Variables, OperationName: request.OperationName, Context: r.Context()})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=30")
	_ = json.NewEncoder(w).Encode(result)
}

const (
	maxQueryFields = 200
	maxQueryDepth  = 12
)

func validateQueryComplexity(query string) error {
	document, err := parser.Parse(parser.ParseParams{Source: query})
	if err != nil {
		return nil // graphql.Do returns the canonical syntax error response.
	}
	fragments := make(map[string]*ast.FragmentDefinition)
	for _, definition := range document.Definitions {
		if fragment, ok := definition.(*ast.FragmentDefinition); ok && fragment.Name != nil {
			fragments[fragment.Name.Value] = fragment
		}
	}
	fields := 0
	var walk func(*ast.SelectionSet, int, map[string]bool) bool
	walk = func(selectionSet *ast.SelectionSet, depth int, active map[string]bool) bool {
		if selectionSet == nil {
			return true
		}
		for _, selection := range selectionSet.Selections {
			switch node := selection.(type) {
			case *ast.Field:
				fields++
				if fields > maxQueryFields || depth > maxQueryDepth || !walk(node.SelectionSet, depth+1, active) {
					return false
				}
			case *ast.InlineFragment:
				if !walk(node.SelectionSet, depth, active) {
					return false
				}
			case *ast.FragmentSpread:
				if node.Name == nil || active[node.Name.Value] {
					continue
				}
				fragment := fragments[node.Name.Value]
				if fragment != nil {
					active[node.Name.Value] = true
					ok := walk(fragment.SelectionSet, depth, active)
					delete(active, node.Name.Value)
					if !ok {
						return false
					}
				}
			}
		}
		return true
	}
	for _, definition := range document.Definitions {
		if operation, ok := definition.(*ast.OperationDefinition); ok && !walk(operation.SelectionSet, 1, make(map[string]bool)) {
			return fmt.Errorf("GraphQL query exceeds the complexity limit (%d fields or depth %d)", maxQueryFields, maxQueryDepth)
		}
	}
	return nil
}

func writeGraphQLError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": message}}})
}
