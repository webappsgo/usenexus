package config

import (
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type configWithoutYAMLHook Config

// UnmarshalYAML accepts the project's full boolean vocabulary in YAML fields.
func (cfg *Config) UnmarshalYAML(node *yaml.Node) error {
	if cfg == nil {
		return nil
	}
	normalizeYAMLBooleans(node, reflect.ValueOf(cfg).Elem(), "")
	if err := node.Decode((*configWithoutYAMLHook)(cfg)); err != nil {
		return err
	}
	cfg.Users = cfg.Server.Users
	if serverNode := yamlMapNode(node, "server"); yamlMapNode(serverNode, "database") == nil {
		if legacyDatabase := yamlMapNode(node, "database"); legacyDatabase != nil {
			settings := cfg.Server.Database
			if err := legacyDatabase.Decode(&settings); err != nil {
				return err
			}
			cfg.Server.Database = settings
		}
	}
	cfg.Database = cfg.Server.Database
	return nil
}

func normalizeYAMLBooleans(node *yaml.Node, target reflect.Value, path string) {
	if target.IsValid() && target.Kind() == reflect.Pointer {
		if target.IsNil() {
			return
		}
		target = target.Elem()
	}
	if !target.IsValid() {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode, valueNode := node.Content[index], node.Content[index+1]
			key := keyNode.Value
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			child := yamlFieldValue(target, key)
			if child.IsValid() {
				normalizeYAMLBooleans(valueNode, child, childPath)
			}
		}
	case yaml.SequenceNode:
		if target.Kind() != reflect.Slice && target.Kind() != reflect.Array {
			return
		}
		for index, item := range node.Content {
			child := reflect.Zero(target.Type().Elem())
			if target.Kind() == reflect.Slice && target.Len() > index {
				child = target.Index(index)
			}
			normalizeYAMLBooleans(item, child, path)
		}
	case yaml.ScalarNode:
		if target.Kind() != reflect.Bool || node.Tag == "!!null" {
			return
		}
		value := ParseBoolOrDefault(path, node.Value, target.Bool())
		node.Value = map[bool]string{true: "true", false: "false"}[value]
		node.Tag = "!!bool"
		node.Style = 0
	}
}

func yamlFieldValue(target reflect.Value, key string) reflect.Value {
	switch target.Kind() {
	case reflect.Struct:
		typeOf := target.Type()
		for index := 0; index < target.NumField(); index++ {
			field := typeOf.Field(index)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "" {
				name = field.Name
			}
			if name == key && target.Field(index).CanInterface() {
				return target.Field(index)
			}
		}
	case reflect.Map:
		if target.Type().Key().Kind() == reflect.String {
			value := target.MapIndex(reflect.ValueOf(key).Convert(target.Type().Key()))
			if value.IsValid() {
				return value
			}
			return reflect.Zero(target.Type().Elem())
		}
	}
	return reflect.Value{}
}
