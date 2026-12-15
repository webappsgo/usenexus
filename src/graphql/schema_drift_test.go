package graphql

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/swagger"
)

func TestGraphQLSchemaSnapshotAndIDEAInventoryDrift(t *testing.T) {
	openAPI, err := swagger.GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI contract: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatalf("decode OpenAPI contract: %v", err)
	}
	wantSDL, err := SchemaSDL(document)
	if err != nil {
		t.Fatalf("derive GraphQL schema: %v", err)
	}
	gotSDL, err := os.ReadFile("schema.graphql")
	if err != nil {
		t.Fatalf("read generated GraphQL snapshot: %v", err)
	}
	if string(gotSDL) != string(wantSDL) {
		t.Fatal("generated GraphQL schema snapshot is stale")
	}
	schema, err := SchemaFromOpenAPI(document)
	if err != nil {
		t.Fatalf("build GraphQL schema: %v", err)
	}
	queryFields := schema.QueryType().Fields()
	operations, err := publicReadOperations(document)
	if err != nil {
		t.Fatalf("derive public GraphQL reads: %v", err)
	}
	for _, operation := range operations {
		if _, ok := queryFields[operation.field]; !ok {
			t.Errorf("OpenAPI GET %s maps to missing GraphQL field %q", operation.path, operation.field)
		}
	}
	idea, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatalf("read IDEA.md route inventory: %v", err)
	}
	text := string(idea)
	start := strings.Index(text, "### API routes")
	if start < 0 {
		t.Fatal("IDEA.md has no ### API routes subsection")
	}
	end := strings.Index(text[start+len("### API routes"):], "\n### ")
	if end >= 0 {
		text = text[start : start+len("### API routes")+end]
	} else {
		text = text[start:]
	}
	fieldColumn := -1
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := markdownCells(line)
		if len(cells) == 0 {
			continue
		}
		if cells[0] == "Method" {
			for index, cell := range cells {
				if cell == "GraphQL field" {
					fieldColumn = index
				}
			}
			break
		}
	}
	if fieldColumn < 0 {
		t.Fatal("IDEA.md API routes table has no GraphQL field column")
	}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := markdownCells(line)
		if len(cells) <= fieldColumn || cells[0] == "Method" || strings.HasPrefix(cells[0], "---") {
			continue
		}
		methods := strings.FieldsFunc(cells[0], func(r rune) bool { return r == ',' || r == '/' || r == ' ' })
		isRead := false
		for _, method := range methods {
			if method == "GET" {
				isRead = true
			}
		}
		if !isRead {
			continue
		}
		if err := validateGraphQLInventoryCell(markdownRoutePath(cells[1]), cells[fieldColumn], document); err != nil {
			t.Error(err)
		}
	}
}

func markdownRoutePath(cell string) string {
	start := strings.IndexByte(cell, '`')
	if start >= 0 {
		remainder := cell[start+1:]
		if end := strings.IndexByte(remainder, '`'); end >= 0 {
			return remainder[:end]
		}
	}
	return strings.TrimSpace(cell)
}

func validateGraphQLInventoryCell(path, field string, document map[string]any) error {
	paths, _ := document["paths"].(map[string]any)
	item, _ := paths[path].(map[string]any)
	get, _ := item["get"].(map[string]any)
	if get == nil {
		return fmt.Errorf("IDEA.md GET route %s has no matching OpenAPI GET operation", path)
	}
	if rawReason, exists := get["x-graphql-exclude"]; exists {
		reason, ok := rawReason.(string)
		if !ok || !validGraphQLExclusionReason(reason) {
			return fmt.Errorf("OpenAPI GET %s has invalid GraphQL exclusion reason %q", path, rawReason)
		}
		if want := "- (" + reason + ")"; field != want {
			return fmt.Errorf("IDEA.md GET %s declares %q; OpenAPI exclusion requires %q", path, field, want)
		}
		return nil
	}
	if lenSecurity(get["security"]) > 0 {
		if field != "- (Authenticated)" {
			return fmt.Errorf("IDEA.md GET %s declares %q; authenticated reads require %q", path, field, "- (Authenticated)")
		}
		return nil
	}
	operations, err := publicReadOperations(document)
	if err != nil {
		return fmt.Errorf("derive GraphQL contract for %s: %w", path, err)
	}
	for _, operation := range operations {
		if operation.path == path {
			if field != operation.field {
				return fmt.Errorf("IDEA.md GET %s declares GraphQL field %q; deterministic field is %q", path, field, operation.field)
			}
			return nil
		}
	}
	return fmt.Errorf("OpenAPI GET %s has neither a public GraphQL field nor a documented exclusion", path)
}

func validGraphQLExclusionReason(reason string) bool {
	switch reason {
	case "Binary", "service auth", "Internal", "Authenticated", "Transport", "Cookie write", "Personalized", "Redirect", "Document", "Compatibility", "Stateful":
		return true
	default:
		return false
	}
}

func TestGraphQLInventoryRejectsIncorrectFieldAndExclusionReason(t *testing.T) {
	openAPI, err := swagger.GenerateJSON()
	if err != nil {
		t.Fatalf("generate OpenAPI contract: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatalf("decode OpenAPI contract: %v", err)
	}
	if err := validateGraphQLInventoryCell("/groups", "groupsByGroup", document); err == nil {
		t.Fatal("wrong existing GraphQL field passed route inventory validation")
	}
	if err := validateGraphQLInventoryCell("/server/contact", "- (Document)", document); err == nil {
		t.Fatal("wrong GraphQL exclusion reason passed route inventory validation")
	}
}

func TestNormalizeGraphQLDynamicMapsAsSortedEntryLists(t *testing.T) {
	spec := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"avatar": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"urls": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
	value := map[string]any{"avatar": map[string]any{"urls": map[string]string{"z": "https://example.test/z", "a": "https://example.test/a"}}}
	want := map[string]any{"avatar": map[string]any{"urls": []any{
		map[string]any{"key": "a", "value": "https://example.test/a"},
		map[string]any{"key": "z", "value": "https://example.test/z"},
	}}}
	if got := normalizeGraphQLValue(value, spec); !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized map = %#v, want %#v", got, want)
	}
}

func markdownCells(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	cells := strings.Split(line, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}
