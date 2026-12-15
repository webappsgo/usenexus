package swagger

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

func TestEmbeddedOpenAPIMatchesCodeAnnotations(t *testing.T) {
	want, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate annotated OpenAPI JSON: %v", err)
	}
	if !bytes.Equal(generatedOpenAPI, want) {
		t.Fatal("embedded OpenAPI JSON is stale; run go generate ./src/swagger")
	}
}

func TestGraphQLReadAnnotationsAreTypedAndOperationIDsAreUnique(t *testing.T) {
	generated, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate annotated OpenAPI JSON: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(generated, &document); err != nil {
		t.Fatalf("decode generated OpenAPI JSON: %v", err)
	}
	if err := validateRequiredProperties(document, "openapi"); err != nil {
		t.Fatal(err)
	}
	paths, _ := document["paths"].(map[string]any)
	ids := make(map[string]string)
	for path, raw := range paths {
		methods, _ := raw.(map[string]any)
		for method, rawOperation := range methods {
			operation, _ := rawOperation.(map[string]any)
			id, _ := operation["operationId"].(string)
			if id == "" {
				t.Errorf("%s %s is missing operationId", method, path)
			} else if previous := ids[id]; previous != "" {
				t.Errorf("operationId %q is shared by %s and %s %s", id, previous, method, path)
			} else {
				ids[id] = method + " " + path
			}
		}
		get, _ := methods["get"].(map[string]any)
		if get == nil || get["x-graphql-exclude"] != nil || lenSecurityRequirements(get["security"]) > 0 {
			continue
		}
		responses, _ := get["responses"].(map[string]any)
		success, _ := responses["200"].(map[string]any)
		content, _ := success["content"].(map[string]any)
		jsonContent, _ := content["application/json"].(map[string]any)
		schema, _ := jsonContent["schema"].(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		if data, ok := properties["data"].(map[string]any); !ok || data == nil {
			t.Errorf("public GET %s has no typed GraphQL data schema or exclusion reason", path)
		}
	}
}

func TestProtectedOpenAPIOperationsDeclareSupportedAuthentication(t *testing.T) {
	generated, err := GenerateJSON()
	if err != nil {
		t.Fatalf("generate annotated OpenAPI JSON: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(generated, &document); err != nil {
		t.Fatalf("decode generated OpenAPI JSON: %v", err)
	}
	paths, _ := document["paths"].(map[string]any)
	for path, methods := range openAPIOperationSecurity {
		operations, _ := paths[path].(map[string]any)
		for method, want := range methods {
			operation, _ := operations[method].(map[string]any)
			if operation == nil {
				t.Errorf("secured route %s %s is missing", method, path)
				continue
			}
			got, err := json.Marshal(operation["security"])
			if err != nil {
				t.Errorf("encode security for %s %s: %v", method, path, err)
				continue
			}
			wantJSON, err := json.Marshal(want)
			if err != nil {
				t.Fatalf("encode expected security for %s %s: %v", method, path, err)
			}
			if !bytes.Equal(got, wantJSON) {
				t.Errorf("security for %s %s = %s, want %s", method, path, got, wantJSON)
			}
		}
	}
}

func validateRequiredProperties(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		if required, exists := typed["required"]; exists && required == nil {
			return fmt.Errorf("%s.required must be omitted or an array, not null", path)
		}
		for key, child := range typed {
			if err := validateRequiredProperties(child, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for index, child := range typed {
			if err := validateRequiredProperties(child, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestFilterMountedRemovesOnlyUnavailableOperations(t *testing.T) {
	document := map[string]any{"x-unversioned-aliases": map[string]any{"/api/groups": "/groups", "/api/unavailable": "/groups"}, "paths": map[string]any{
		"/groups":         map[string]any{"get": map[string]any{}, "post": map[string]any{}},
		"/groups/{group}": map[string]any{"get": map[string]any{}},
		"/orgs":           map[string]any{"get": map[string]any{"x-mounted-when": "server.orgs.enabled"}},
	}}
	mounted := map[string]map[string]struct{}{
		"get": {"/groups": {}, "/groups/{group}": {}, "/api/groups": {}},
	}
	FilterMounted(document, mounted, map[string]bool{"server.orgs.enabled": false})
	paths := document["paths"].(map[string]any)
	groups := paths["/groups"].(map[string]any)
	if len(groups) != 1 {
		t.Fatalf("expected only mounted GET operation, got %#v", groups)
	}
	if _, ok := paths["/groups/{group}"]; !ok {
		t.Fatal("mounted group detail operation was removed")
	}
	if _, ok := paths["/orgs"]; ok {
		t.Fatal("operation whose mount condition is false was retained")
	}
	aliases := document["x-unversioned-aliases"].(map[string]any)
	if _, ok := aliases["/api/groups"]; !ok {
		t.Fatal("mounted alias was removed")
	}
	if _, ok := aliases["/api/unavailable"]; ok {
		t.Fatal("unmounted alias was retained")
	}
}
