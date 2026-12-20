package config

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type DirectorySettings struct {
	Data   string
	Cache  string
	Log    string
	Backup string
}

// PeekDirectorySettings reads only directory keys from server.yml and its drop-ins.
func PeekDirectorySettings(configDir string) DirectorySettings {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	basePath := filepath.Join(configDir, "server.yml")
	mergeDirectoryLayer(root, basePath)
	dropInDir := filepath.Join(configDir, "server.d")
	entries, err := os.ReadDir(dropInDir)
	if err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
				continue
			}
			info, statErr := os.Stat(filepath.Join(dropInDir, name))
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			mergeDirectoryLayer(root, filepath.Join(dropInDir, name))
		}
	}
	read := func(section string) string {
		value := yamlMapNode(yamlMapNode(root, section), "dir")
		if value == nil || value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return ""
		}
		return strings.TrimSpace(value.Value)
	}
	return DirectorySettings{Data: read("data"), Cache: read("cache"), Log: read("log"), Backup: read("backup")}
}

func mergeDirectoryLayer(root *yaml.Node, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode || rejectDuplicateYAMLKeys(&document) != nil {
		return
	}
	layer := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, section := range []string{"data", "cache", "log", "backup"} {
		if value := yamlMapNode(document.Content[0], section); value != nil && value.Kind == yaml.MappingNode {
			setYAMLNode(layer, section, value)
		}
	}
	mergeYAMLNode(root, layer)
}
