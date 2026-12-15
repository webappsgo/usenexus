package graphql

import (
	"fmt"
	"sort"
	"strings"

	graphlib "github.com/graphql-go/graphql"
)

// SchemaSDL prints the deterministic SDL snapshot for the OpenAPI-derived schema.
func SchemaSDL(document map[string]any) ([]byte, error) {
	schema, err := SchemaFromOpenAPI(document)
	if err != nil {
		return nil, err
	}
	types := schema.TypeMap()
	names := make([]string, 0, len(types))
	for name, value := range types {
		if _, ok := value.(*graphlib.Object); ok && !strings.HasPrefix(name, "__") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var output strings.Builder
	for _, name := range names {
		object, ok := types[name].(*graphlib.Object)
		if !ok {
			continue
		}
		fmt.Fprintf(&output, "type %s {\n", name)
		fields := object.Fields()
		fieldNames := make([]string, 0, len(fields))
		for fieldName := range fields {
			fieldNames = append(fieldNames, fieldName)
		}
		sort.Strings(fieldNames)
		for _, fieldName := range fieldNames {
			field := fields[fieldName]
			fmt.Fprintf(&output, "  %s", fieldName)
			if len(field.Args) > 0 {
				args := append([]*graphlib.Argument(nil), field.Args...)
				sort.Slice(args, func(i, j int) bool { return args[i].Name() < args[j].Name() })
				output.WriteByte('(')
				for index, argument := range args {
					if index > 0 {
						output.WriteString(", ")
					}
					fmt.Fprintf(&output, "%s: %s", argument.Name(), argument.Type.String())
				}
				output.WriteByte(')')
			}
			fmt.Fprintf(&output, ": %s\n", field.Type.String())
		}
		output.WriteString("}\n\n")
	}
	return []byte(strings.TrimRight(output.String(), "\n") + "\n"), nil
}
