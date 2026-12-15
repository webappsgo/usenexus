package graphql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	graphlib "github.com/graphql-go/graphql"
	"github.com/webappsgo/usenexus/src/server/store"
	"github.com/webappsgo/usenexus/src/swagger"
)

// ReadOperation executes one anonymous, public REST read using its OpenAPI path.
type ReadOperation func(context.Context, string, map[string]interface{}) (interface{}, error)

type queryOperation struct {
	field       string
	operationID string
	path        string
	args        []queryArgument
	result      map[string]any
}

type queryArgument struct {
	name     string
	argName  string
	typeSpec map[string]any
	required bool
}

// NewSchema builds the public read schema from the generated OpenAPI contract.
func NewSchema(_ interface{}, _ ...bool) (graphlib.Schema, error) {
	document, err := swagger.Spec(swagger.DefaultConfig())
	if err != nil {
		return graphlib.Schema{}, err
	}
	return schemaFromOpenAPI(document, nil)
}

func schemaFromOpenAPI(document map[string]any, read ReadOperation) (graphlib.Schema, error) {
	operations, err := publicReadOperations(document)
	if err != nil {
		return graphlib.Schema{}, err
	}
	objectTypes := make(map[string]*graphlib.Object)
	buildType := func(spec map[string]any, name string) graphlib.Output {
		return graphQLOutputType(spec, name, objectTypes)
	}
	fields := graphlib.Fields{}
	for _, operation := range operations {
		args := graphlib.FieldConfigArgument{}
		for _, arg := range operation.args {
			typeValue := buildType(arg.typeSpec, operation.field+pascalName(arg.name)+"Input")
			if arg.required {
				typeValue = graphlib.NewNonNull(typeValue)
			}
			args[arg.argName] = &graphlib.ArgumentConfig{Type: typeValue}
		}
		resolver := operation
		fields[operation.field] = &graphlib.Field{
			Type: buildType(operation.result, pascalName(operation.field)+"Result"),
			Args: args,
			Resolve: func(params graphlib.ResolveParams) (interface{}, error) {
				if read == nil {
					return nil, restReadError{status: 503, code: "service_unavailable", message: "Public read operation is unavailable."}
				}
				arguments := make(map[string]interface{}, len(resolver.args))
				for _, argument := range resolver.args {
					if value, ok := params.Args[argument.argName]; ok {
						arguments[argument.name] = value
					}
				}
				value, err := read(params.Context, resolver.path, arguments)
				if err != nil {
					return nil, err
				}
				if resolver.path == "/server/healthz" {
					value = normalizeHealthMaps(value)
				}
				return normalizeGraphQLValue(value, resolver.result), nil
			},
		}
	}
	query := graphlib.NewObject(graphlib.ObjectConfig{Name: "Query", Description: "Read-only public usenexus API queries.", Fields: fields})
	return graphlib.NewSchema(graphlib.SchemaConfig{Query: query, Types: sortedObjectTypes(objectTypes)})
}

// SchemaFromOpenAPI derives the public read schema from the supplied OpenAPI document.
func SchemaFromOpenAPI(document map[string]any) (graphlib.Schema, error) {
	return schemaFromOpenAPI(document, nil)
}

func storeReadOperation(database *store.Store) ReadOperation {
	return func(ctx context.Context, path string, arguments map[string]interface{}) (interface{}, error) {
		if database == nil {
			return nil, RESTError(503, "service_unavailable", "The public data store is unavailable.")
		}
		var value interface{}
		switch path {
		case "/groups":
			groups, err := database.ListGroups(ctx)
			if err != nil {
				return nil, err
			}
			public := make([]store.Group, 0, len(groups))
			for _, group := range groups {
				if group.Visibility == "public" {
					public = append(public, group)
				}
			}
			value = public
		case "/groups/{group}":
			group, err := database.GroupByName(ctx, stringValue(arguments["group"]))
			if errors.Is(err, sql.ErrNoRows) || (err == nil && group.Visibility != "public") {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			value = group
		case "/groups/{group}/articles":
			name := stringValue(arguments["group"])
			group, err := database.GroupByName(ctx, name)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && group.Visibility != "public") {
				return []store.Article{}, nil
			}
			if err != nil {
				return nil, err
			}
			articles, err := database.ListVisibleGroupArticles(ctx, name, 100)
			if err != nil {
				return nil, err
			}
			value = articles
		case "/articles/{message_id}":
			article, _, err := database.PublicArticle(ctx, stringValue(arguments["message_id"]))
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			value = article
		default:
			return nil, RESTError(404, "NOT_FOUND", "The public read operation is unavailable.")
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		var decoded interface{}
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	}
}

func stringValue(value interface{}) string { result, _ := value.(string); return result }

func publicReadOperations(document map[string]any) ([]queryOperation, error) {
	paths, _ := document["paths"].(map[string]any)
	var operations []queryOperation
	fieldIDs := make(map[string][]int)
	for path, raw := range paths {
		methods, _ := raw.(map[string]any)
		get, _ := methods["get"].(map[string]any)
		if get == nil || get["x-graphql-exclude"] != nil || lenSecurity(get["security"]) > 0 {
			continue
		}
		operationID, _ := get["operationId"].(string)
		if operationID == "" {
			return nil, fmt.Errorf("public GET %s is missing operationId", path)
		}
		responses, _ := get["responses"].(map[string]any)
		success, _ := responses["200"].(map[string]any)
		content, _ := success["content"].(map[string]any)
		jsonContent, _ := content["application/json"].(map[string]any)
		schema, _ := jsonContent["schema"].(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		data, _ := properties["data"].(map[string]any)
		if data == nil {
			return nil, fmt.Errorf("public GET %s is missing a typed 200 application/json data schema", path)
		}
		field := graphQLFieldName(operationID)
		if isHealthPath(path) {
			field = "health"
			data = healthGraphQLSchema(data)
		}
		args, err := operationArguments(get)
		if err != nil {
			return nil, fmt.Errorf("operation %s: %w", operationID, err)
		}
		operations = append(operations, queryOperation{field: field, operationID: operationID, path: path, args: args, result: data})
		fieldIDs[field] = append(fieldIDs[field], len(operations)-1)
	}
	for _, indexes := range fieldIDs {
		if len(indexes) < 2 {
			continue
		}
		for _, index := range indexes {
			operations[index].field = graphQLFieldNameKeepVerb(operations[index].operationID)
		}
	}
	var filtered []queryOperation
	for _, operation := range operations {
		if isHealthPath(operation.path) && operation.path != "/server/healthz" {
			continue
		}
		filtered = append(filtered, operation)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].field < filtered[j].field })
	return filtered, nil
}

func lenSecurity(value any) int {
	security, _ := value.([]any)
	if security != nil {
		return len(security)
	}
	typed, _ := value.([]map[string][]string)
	return len(typed)
}

func operationArguments(operation map[string]any) ([]queryArgument, error) {
	parameters, _ := operation["parameters"].([]any)
	if parameters == nil {
		typed, _ := operation["parameters"].([]map[string]any)
		for _, parameter := range typed {
			parameters = append(parameters, parameter)
		}
	}
	arguments := make([]queryArgument, 0, len(parameters))
	for _, raw := range parameters {
		parameter, _ := raw.(map[string]any)
		location, _ := parameter["in"].(string)
		if location != "path" && location != "query" {
			continue
		}
		name, _ := parameter["name"].(string)
		schema, _ := parameter["schema"].(map[string]any)
		if name == "" || schema == nil {
			return nil, fmt.Errorf("parameter has no name or schema")
		}
		arguments = append(arguments, queryArgument{name: name, argName: lowerCamel(name), typeSpec: schema, required: parameter["required"] == true})
	}
	sort.Slice(arguments, func(i, j int) bool { return arguments[i].name < arguments[j].name })
	return arguments, nil
}

func graphQLOutputType(spec map[string]any, name string, cache map[string]*graphlib.Object) graphlib.Output {
	if ref, _ := spec["$ref"].(string); ref != "" {
		return graphlib.String
	}
	typeName, _ := spec["type"].(string)
	switch typeName {
	case "array":
		items, _ := spec["items"].(map[string]any)
		return graphlib.NewList(graphQLOutputType(items, name+"Item", cache))
	case "object":
		if additional, ok := spec["additionalProperties"].(map[string]any); ok {
			entry := graphlib.NewObject(graphlib.ObjectConfig{Name: name + "Entry", Fields: graphlib.Fields{
				"key":   &graphlib.Field{Type: graphlib.NewNonNull(graphlib.String)},
				"value": &graphlib.Field{Type: graphQLOutputType(additional, name+"Value", cache)},
			}})
			return graphlib.NewList(entry)
		}
		if existing := cache[name]; existing != nil {
			return existing
		}
		object := graphlib.NewObject(graphlib.ObjectConfig{Name: name, Fields: graphlib.Fields{}})
		cache[name] = object
		properties, _ := spec["properties"].(map[string]any)
		required := make(map[string]bool)
		if names, ok := spec["required"].([]any); ok {
			for _, field := range names {
				if value, ok := field.(string); ok {
					required[value] = true
				}
			}
		} else if names, ok := spec["required"].([]string); ok {
			for _, field := range names {
				required[field] = true
			}
		}
		fields := graphlib.Fields{}
		for _, key := range sortedMapKeys(properties) {
			fieldSchema, _ := properties[key].(map[string]any)
			if fieldSchema == nil {
				continue
			}
			fieldName := lowerCamel(key)
			fieldType := graphQLOutputType(fieldSchema, name+pascalName(fieldName), cache)
			if required[key] {
				fieldType = graphlib.NewNonNull(fieldType)
			}
			jsonName := key
			fields[fieldName] = &graphlib.Field{Type: fieldType, Resolve: func(params graphlib.ResolveParams) (interface{}, error) {
				return mapValue(params.Source, jsonName), nil
			}}
		}
		for field, config := range fields {
			object.AddFieldConfig(field, config)
		}
		return object
	case "integer":
		return graphlib.Int
	case "number":
		return graphlib.Float
	case "boolean":
		return graphlib.Boolean
	default:
		return graphlib.String
	}
}

func sortedObjectTypes(cache map[string]*graphlib.Object) []graphlib.Type {
	keys := make([]string, 0, len(cache))
	for key := range cache {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]graphlib.Type, 0, len(keys))
	for _, key := range keys {
		result = append(result, cache[key])
	}
	return result
}

func sortedMapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func mapValue(source any, key string) any {
	if values, ok := source.(map[string]interface{}); ok {
		return values[key]
	}
	return nil
}

func normalizeGraphQLValue(value any, spec map[string]any) any {
	if value == nil || spec == nil {
		return value
	}
	typeName, _ := spec["type"].(string)
	switch typeName {
	case "array":
		items, _ := spec["items"].(map[string]any)
		values, ok := value.([]any)
		if !ok {
			return value
		}
		normalized := make([]any, len(values))
		for index, item := range values {
			normalized[index] = normalizeGraphQLValue(item, items)
		}
		return normalized
	case "object":
		values, ok := graphQLObjectValue(value)
		if !ok {
			return value
		}
		if additional, ok := spec["additionalProperties"].(map[string]any); ok {
			keys := sortedMapKeys(values)
			entries := make([]any, 0, len(keys))
			for _, key := range keys {
				entries = append(entries, map[string]any{
					"key":   key,
					"value": normalizeGraphQLValue(values[key], additional),
				})
			}
			return entries
		}
		properties, _ := spec["properties"].(map[string]any)
		normalized := make(map[string]any, len(values))
		for key, item := range values {
			fieldSpec, _ := properties[key].(map[string]any)
			normalized[key] = normalizeGraphQLValue(item, fieldSpec)
		}
		return normalized
	default:
		return value
	}
}

func graphQLObjectValue(value any) (map[string]any, bool) {
	switch values := value.(type) {
	case map[string]any:
		return values, true
	case map[string]string:
		converted := make(map[string]any, len(values))
		for key, item := range values {
			converted[key] = item
		}
		return converted, true
	default:
		return nil, false
	}
}

func graphQLFieldName(operationID string) string {
	name := lowerCamel(operationID)
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
			name = strings.ToLower(name[len(prefix):len(prefix)+1]) + name[len(prefix)+1:]
			break
		}
	}
	return name
}

func graphQLFieldNameKeepVerb(operationID string) string { return lowerCamel(operationID) }

func lowerCamel(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' || r == ' ' })
	if len(parts) == 0 {
		return name
	}
	var result strings.Builder
	for i, part := range parts {
		if i == 0 {
			result.WriteString(strings.ToLower(part[:1]) + part[1:])
		} else {
			result.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return result.String()
}

func pascalName(name string) string {
	name = lowerCamel(name)
	if name == "" {
		return "Result"
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func isHealthPath(path string) bool { return strings.Contains(path, "/healthz") }

func normalizeHealthMaps(value any) any {
	data, ok := value.(map[string]interface{})
	if !ok {
		return value
	}
	for _, key := range []string{"checks", "stats"} {
		entries, ok := data[key].(map[string]interface{})
		if !ok {
			continue
		}
		names := make([]string, 0, len(entries))
		for name := range entries {
			names = append(names, name)
		}
		sort.Strings(names)
		list := make([]map[string]interface{}, 0, len(names))
		for _, name := range names {
			entry := map[string]interface{}{"name": name}
			if key == "checks" {
				entry["status"] = entries[name]
			} else {
				entry["value"] = entries[name]
			}
			list = append(list, entry)
		}
		data[key] = list
	}
	return data
}

func healthGraphQLSchema(spec map[string]any) map[string]any {
	clone := make(map[string]any, len(spec))
	for key, value := range spec {
		clone[key] = value
	}
	properties, _ := spec["properties"].(map[string]any)
	graphqlProperties := make(map[string]any, len(properties))
	for key, value := range properties {
		graphqlProperties[key] = value
	}
	graphqlProperties["checks"] = map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"name", "status"}, "properties": map[string]any{"name": map[string]any{"type": "string"}, "status": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}}}
	graphqlProperties["stats"] = map[string]any{"type": "array", "items": map[string]any{"type": "object", "required": []string{"name", "value"}, "properties": map[string]any{"name": map[string]any{"type": "string"}, "value": map[string]any{"type": "integer"}}}}
	clone["properties"] = graphqlProperties
	return clone
}
