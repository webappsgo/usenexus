package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type legacyAppSecretSource struct {
	path      string
	data      []byte
	document  yaml.Node
	fieldKeys []string
}

var legacyAppSecretFields = []struct {
	key  string
	name string
}{
	{key: "installation_secret", name: "installation_secret"},
	{key: "installation_secret_previous", name: "installation_secret_previous"},
	{key: "installation_secret_previous_expires", name: "installation_secret_previous_until"},
	{key: "encryption_key_previous", name: "encryption_key_previous"},
	{key: "encryption_key_previous_expires", name: "encryption_key_previous_until"},
}

// MigrateLegacyAppSecrets stores legacy rotation values before removing their source keys.
func MigrateLegacyAppSecrets(configPath string, persist func(map[string]string) error) (bool, error) {
	paths, err := legacyAppSecretConfigPaths(configPath)
	if err != nil {
		return false, err
	}
	values := make(map[string]string)
	sources := make([]legacyAppSecretSource, 0)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("read legacy application secret configuration %s: %w", filepath.Base(path), err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
			continue
		}
		if err := rejectDuplicateYAMLKeys(&document); err != nil {
			continue
		}
		server := yamlMapChild(document.Content[0], "server")
		security := yamlMapChild(server, "security")
		var fieldKeys []string
		for _, field := range legacyAppSecretFields {
			value := yamlMapNode(security, field.key)
			if value == nil {
				continue
			}
			fieldKeys = append(fieldKeys, field.key)
			if value.Kind != yaml.ScalarNode || value.Tag == "!!null" || value.Value == "" {
				return false, fmt.Errorf("legacy application secret %s in %s is invalid", field.key, filepath.Base(path))
			}
			secretValue := value.Value
			if field.name == "installation_secret" {
				key, decodeErr := base64.RawStdEncoding.DecodeString(secretValue)
				if decodeErr != nil || len(key) != 32 {
					key, decodeErr = base64.StdEncoding.DecodeString(secretValue)
				}
				if decodeErr != nil || len(key) != 32 {
					return false, fmt.Errorf("legacy application secret %s in %s is not a valid 32-byte key", field.key, filepath.Base(path))
				}
				secretValue = base64.RawStdEncoding.EncodeToString(key)
			}
			values[field.name] = secretValue
		}
		if len(fieldKeys) > 0 {
			sources = append(sources, legacyAppSecretSource{path: path, data: data, document: document, fieldKeys: fieldKeys})
		}
	}
	if len(sources) == 0 {
		return false, nil
	}
	if persist == nil {
		return false, errors.New("legacy application secret importer is required")
	}
	for _, source := range sources {
		if err := ensureMigrationBackup(source.path, source.data); err != nil {
			return false, fmt.Errorf("back up legacy application secret configuration %s: %w", filepath.Base(source.path), err)
		}
	}
	if err := persist(values); err != nil {
		return false, fmt.Errorf("import legacy application secrets: %w", err)
	}
	for _, source := range sources {
		server := yamlMapChild(source.document.Content[0], "server")
		security := yamlMapChild(server, "security")
		for _, key := range source.fieldKeys {
			removeYAMLMapValue(security, key)
		}
		if security != nil && len(security.Content) == 0 {
			removeYAMLMapValue(server, "security")
		}
		if err := saveYAMLConfig(source.path, &source.document); err != nil {
			return false, fmt.Errorf("remove migrated application secrets from %s: %w", filepath.Base(source.path), err)
		}
	}
	return true, nil
}

func legacyAppSecretConfigPaths(configPath string) ([]string, error) {
	paths := []string{configPath}
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read legacy application secret drop-ins: %w", err)
	}
	var dropIns []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(directory, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			if entry.Type()&fs.ModeSymlink != 0 {
				continue
			}
			resolved = path
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		dropIns = append(dropIns, resolved)
	}
	sort.Slice(dropIns, func(i, j int) bool {
		left, right := filepath.Base(dropIns[i]), filepath.Base(dropIns[j])
		if left == "cluster.yml" {
			return false
		}
		if right == "cluster.yml" {
			return true
		}
		return left < right
	})
	return append(paths, dropIns...), nil
}
