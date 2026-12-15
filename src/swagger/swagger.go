package swagger

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:generate go run ./cmd/generate -output openapi.json

//go:embed openapi.json
var generatedOpenAPI []byte

// Spec returns the embedded OpenAPI document with deployment-specific values substituted.
func Spec(config Config) (map[string]any, error) {
	if config.APIVersion == "" || config.AdminPath == "" || config.AdminSessionCookie == "" || config.UserSessionCookie == "" {
		return nil, fmt.Errorf("OpenAPI runtime configuration is incomplete")
	}
	data := bytes.Clone(generatedOpenAPI)
	replacements := [][2]string{
		{"{api_version}", config.APIVersion},
		{"{admin_path}", config.AdminPath},
		{"{admin_session_cookie}", config.AdminSessionCookie},
		{"{user_session_cookie}", config.UserSessionCookie},
	}
	text := string(data)
	for _, replacement := range replacements {
		text = strings.ReplaceAll(text, replacement[0], replacement[1])
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(text), &document); err != nil {
		return nil, fmt.Errorf("decode generated OpenAPI document: %w", err)
	}
	return document, nil
}

// FilterMounted removes OpenAPI operations whose paths are not mounted by this server instance.
func FilterMounted(document map[string]any, mounted map[string]map[string]struct{}, conditions ...map[string]bool) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	for path, rawOperations := range paths {
		operations, ok := rawOperations.(map[string]any)
		if !ok {
			delete(paths, path)
			continue
		}
		for method := range operations {
			op, ok := operations[method].(map[string]any)
			if !ok {
				delete(operations, method)
				continue
			}
			condition, conditional := op["x-mounted-when"].(string)
			conditionEnabled := !conditional || len(conditions) == 0 || conditions[0][condition]
			if _, exists := mounted[method][path]; !exists || !conditionEnabled {
				delete(operations, method)
			}
		}
		if len(operations) == 0 {
			delete(paths, path)
		}
	}
	if aliases, ok := document["x-unversioned-aliases"].(map[string]any); ok {
		for alias, target := range aliases {
			targetPath, ok := target.(string)
			if !ok || paths[targetPath] == nil {
				delete(aliases, alias)
				continue
			}
			targetOperations, ok := paths[targetPath].(map[string]any)
			if !ok {
				delete(aliases, alias)
				continue
			}
			mountedAlias := false
			for method := range targetOperations {
				if _, exists := mounted[method][alias]; exists {
					mountedAlias = true
					break
				}
			}
			if !mountedAlias {
				delete(aliases, alias)
			}
		}
	}
}
