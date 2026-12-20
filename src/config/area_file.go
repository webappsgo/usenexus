package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var sharedAreaWriters = struct {
	sync.RWMutex
	writers map[string]func(string, string, []byte, []byte) error
}{writers: make(map[string]func(string, string, []byte, []byte) error)}

var sharedSecretWriters = struct {
	sync.RWMutex
	writers map[string]func(string, []byte, []byte) error
}{writers: make(map[string]func(string, []byte, []byte) error)}

// RegisterSharedAreaWriter installs the database-first persistence hook for one configuration directory.
func RegisterSharedAreaWriter(configPath string, writer func(string, string, []byte, []byte) error) func() {
	key := configPathKey(configPath)
	sharedAreaWriters.Lock()
	previous := sharedAreaWriters.writers[key]
	if writer == nil {
		delete(sharedAreaWriters.writers, key)
	} else {
		sharedAreaWriters.writers[key] = writer
	}
	sharedAreaWriters.Unlock()
	return func() {
		sharedAreaWriters.Lock()
		if previous == nil {
			delete(sharedAreaWriters.writers, key)
		} else {
			sharedAreaWriters.writers[key] = previous
		}
		sharedAreaWriters.Unlock()
	}
}

// RegisterSharedSecretWriter installs the database-first persistence hook for secrets.yml.
func RegisterSharedSecretWriter(configPath string, writer func(string, []byte, []byte) error) func() {
	key := configPathKey(filepath.Dir(configPath))
	sharedSecretWriters.Lock()
	previous := sharedSecretWriters.writers[key]
	if writer == nil {
		delete(sharedSecretWriters.writers, key)
	} else {
		sharedSecretWriters.writers[key] = writer
	}
	sharedSecretWriters.Unlock()
	return func() {
		sharedSecretWriters.Lock()
		if previous == nil {
			delete(sharedSecretWriters.writers, key)
		} else {
			sharedSecretWriters.writers[key] = previous
		}
		sharedSecretWriters.Unlock()
	}
}

func sharedSecretWriter(configPath string) func(string, []byte, []byte) error {
	sharedSecretWriters.RLock()
	defer sharedSecretWriters.RUnlock()
	return sharedSecretWriters.writers[configPathKey(filepath.Dir(configPath))]
}

func readAreaDocument(configPath, filename string) (string, *yaml.Node, error) {
	path := configPath
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return "", nil, err
	}
	areaPath := filepath.Join(directory, filename)
	if _, err := os.Lstat(areaPath); err == nil {
		path = areaPath
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", nil, fmt.Errorf("inspect configuration area file %s: %w", filename, err)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		document := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
		return path, document, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("read configuration area file %s: %w", filename, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", nil, fmt.Errorf("parse configuration area file %s: %w", filename, err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return "", nil, fmt.Errorf("configuration area file %s must contain a mapping", filename)
	}
	normalizeCanonicalSections(document.Content[0])
	return path, &document, nil
}

func readAreaDocumentForSave(configPath, filename string) (string, *yaml.Node, error) {
	sharedAreaWriters.RLock()
	writer := sharedAreaWriters.writers[configPathKey(configPath)]
	sharedAreaWriters.RUnlock()
	if writer != nil {
		return readAreaDocument(configPath, filename)
	}
	document, err := mergedConfigurationDocument(configPath)
	if err != nil {
		return "", nil, err
	}
	if len(document.Content) > 0 {
		normalizeCanonicalSections(document.Content[0])
	}
	return configPath, document, nil
}

func saveAreaDocument(configPath, filename string, document *yaml.Node) error {
	sharedAreaWriters.RLock()
	writer := sharedAreaWriters.writers[configPathKey(configPath)]
	sharedAreaWriters.RUnlock()
	if writer == nil {
		return saveChangedAreaValues(configPath, document)
	}
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return err
	}
	path := configPath
	areaPath := filepath.Join(directory, filename)
	if _, err := os.Lstat(areaPath); err == nil {
		path = areaPath
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration area file %s: %w", filename, err)
	}
	var encoded bytes.Buffer
	encoder := yaml.NewEncoder(&encoded)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("encode configuration area file %s: %w", filename, err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("finish configuration area file %s: %w", filename, err)
	}
	previous, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		previous = nil
	} else if err != nil {
		return fmt.Errorf("read existing configuration area file %s: %w", filename, err)
	}
	if err := writer(configPath, filepath.Base(path), previous, encoded.Bytes()); err != nil {
		return fmt.Errorf("persist configuration area file %s to shared database: %w", filename, err)
	}
	if err := saveYAMLConfig(path, document); err != nil {
		return fmt.Errorf("save configuration area file %s: %w", filename, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("protect configuration area file %s: %w", filename, err)
	}
	return nil
}

type areaValueChange struct {
	path  []string
	value *yaml.Node
}

func mergedConfigurationDocument(configPath string) (*yaml.Node, error) {
	base, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		base = []byte("server: {}\n")
	} else if err != nil {
		return nil, fmt.Errorf("read server configuration %s: %w", configPath, err)
	}
	merged, _, err := mergeDropIns(configPath, base)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(merged, &document); err != nil {
		return nil, fmt.Errorf("parse merged configuration %s: %w", configPath, err)
	}
	return &document, nil
}

func saveChangedAreaValues(configPath string, requested *yaml.Node) error {
	before, err := mergedConfigurationDocument(configPath)
	if err != nil {
		return err
	}
	if len(before.Content) == 0 || len(requested.Content) == 0 {
		return errors.New("configuration document must contain a mapping")
	}
	normalizeCanonicalSections(before.Content[0])
	normalizeCanonicalSections(requested.Content[0])
	changes := make([]areaValueChange, 0)
	collectAreaValueChanges(before.Content[0], requested.Content[0], nil, &changes)
	if len(changes) == 0 {
		return nil
	}

	layers, err := configurationWriteLayers(configPath)
	if err != nil {
		return err
	}
	defaultBytes, err := yaml.Marshal(Default())
	if err != nil {
		return fmt.Errorf("encode built-in configuration defaults: %w", err)
	}
	var defaults yaml.Node
	if err := yaml.Unmarshal(defaultBytes, &defaults); err != nil {
		return fmt.Errorf("parse built-in configuration defaults: %w", err)
	}
	normalizeCanonicalSections(defaults.Content[0])
	updated := make(map[string]*yaml.Node)
	for _, change := range changes {
		target := configPath
		var current *yaml.Node
		for _, layer := range layers {
			document, readErr := readConfigLayer(layer)
			if readErr != nil {
				return readErr
			}
			normalizeLegacyOverlaySections(document)
			normalizeCanonicalSections(document.Content[0])
			value := yamlNodeAtPath(document.Content[0], change.path)
			if value == nil {
				if legacyPath := canonicalNotifyLegacyPath(change.path); len(legacyPath) > 0 {
					value = yamlNodeAtPath(document.Content[0], legacyPath)
				}
			}
			if value != nil && value.Tag != "!!null" {
				target = layer
				current = value
			}
		}
		if yamlNodesEqual(current, change.value) {
			continue
		}
		if current == nil && yamlNodesEqual(yamlNodeAtPath(defaults.Content[0], change.path), change.value) {
			continue
		}
		info, statErr := os.Lstat(target)
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration source %s is a symlink and is read-only", target)
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect configuration source %s: %w", target, statErr)
		}
		document := updated[target]
		if document == nil {
			document, err = readConfigLayer(target)
			if err != nil {
				return err
			}
			normalizeLegacyOverlaySections(document)
			normalizeCanonicalSections(document.Content[0])
			updated[target] = document
		}
		if err := setYAMLNodeAtPath(document.Content[0], change.path, change.value); err != nil {
			return fmt.Errorf("update configuration source %s: %w", target, err)
		}
	}
	for path, document := range updated {
		if err := saveYAMLConfig(path, document); err != nil {
			return fmt.Errorf("save configuration source %s: %w", path, err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("protect configuration source %s: %w", path, err)
		}
	}
	return nil
}

func canonicalNotifyLegacyPath(path []string) []string {
	if len(path) < 1 || path[0] != "notify" {
		return nil
	}
	if len(path) == 1 {
		return []string{"server", "notifications"}
	}
	legacy := []string{"server", "notifications"}
	legacy = append(legacy, path[1:]...)
	if len(path) >= 3 && path[1] == "email" {
		field := path[2]
		var mapped []string
		switch field {
		case "smtp_host":
			mapped = []string{"email", "smtp", "host"}
		case "smtp_port":
			mapped = []string{"email", "smtp", "port"}
		case "smtp_username":
			mapped = []string{"email", "smtp", "username"}
		case "smtp_password":
			mapped = []string{"email", "smtp", "password"}
		case "smtp_tls":
			mapped = []string{"email", "smtp", "tls"}
		case "from_name":
			mapped = []string{"email", "from", "name"}
		case "from_email":
			mapped = []string{"email", "from", "email"}
		case "ssl_expiring_days":
			mapped = []string{"ssl_expiring_days"}
		default:
			if strings.HasPrefix(field, "events_") {
				mapped = []string{"email", "events", strings.TrimPrefix(field, "events_")}
			}
		}
		if len(mapped) > 0 {
			legacy = append(legacy[:2], mapped...)
		} else {
			legacy = append(legacy[:2], path[1:]...)
		}
	} else {
		legacy = append(legacy, path[1:]...)
	}
	return legacy
}

func configurationWriteLayers(configPath string) ([]string, error) {
	layers := []string{configPath}
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return layers, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read configuration drop-ins: %w", err)
	}
	names := make([]string, 0, len(entries))
	clusterMode := false
	if base, readErr := readConfigLayer(configPath); readErr == nil && len(base.Content) > 0 {
		server := yamlMapNode(base.Content[0], "server")
		cluster := yamlMapNode(server, "cluster")
		clusterMode = yamlMapNode(cluster, "id") != nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		info, statErr := os.Stat(filepath.Join(directory, name))
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if clusterMode && names[i] == "cluster.yml" {
			return false
		}
		if clusterMode && names[j] == "cluster.yml" {
			return true
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		layers = append(layers, filepath.Join(directory, name))
	}
	return layers, nil
}

func readConfigLayer(path string) (*yaml.Node, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read configuration source %s: %w", path, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse configuration source %s: %w", path, err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration source %s must contain a mapping", path)
	}
	return &document, nil
}

func collectAreaValueChanges(before, after *yaml.Node, prefix []string, changes *[]areaValueChange) {
	if before != nil && after != nil && before.Kind == yaml.MappingNode && after.Kind == yaml.MappingNode {
		keys := make([]string, 0, len(before.Content)/2+len(after.Content)/2)
		seen := make(map[string]bool)
		for index := 0; index+1 < len(before.Content); index += 2 {
			key := before.Content[index].Value
			keys = append(keys, key)
			seen[key] = true
		}
		for index := 0; index+1 < len(after.Content); index += 2 {
			key := after.Content[index].Value
			if !seen[key] {
				keys = append(keys, key)
			}
		}
		for _, key := range keys {
			collectAreaValueChanges(yamlNodeAtPath(before, []string{key}), yamlNodeAtPath(after, []string{key}), append(append([]string(nil), prefix...), key), changes)
		}
		return
	}
	if yamlNodesEqual(before, after) {
		return
	}
	if len(prefix) > 0 {
		*changes = append(*changes, areaValueChange{path: append([]string(nil), prefix...), value: after})
	}
}

func yamlNodeAtPath(node *yaml.Node, path []string) *yaml.Node {
	for _, key := range path {
		if node == nil || node.Kind != yaml.MappingNode {
			return nil
		}
		found := (*yaml.Node)(nil)
		for index := 0; index+1 < len(node.Content); index += 2 {
			if node.Content[index].Value == key {
				found = node.Content[index+1]
				break
			}
		}
		node = found
	}
	return node
}

func yamlNodesEqual(left, right *yaml.Node) bool {
	if left == nil || right == nil {
		return left == right
	}
	if left.Kind != right.Kind || left.Tag != right.Tag || left.Value != right.Value || len(left.Content) != len(right.Content) {
		return false
	}
	if left.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(left.Content); index += 2 {
			key := left.Content[index].Value
			other := yamlNodeAtPath(right, []string{key})
			if other == nil || !yamlNodesEqual(left.Content[index+1], other) {
				return false
			}
		}
		return true
	}
	for index := range left.Content {
		if !yamlNodesEqual(left.Content[index], right.Content[index]) {
			return false
		}
	}
	return true
}

func setYAMLNodeAtPath(root *yaml.Node, path []string, value *yaml.Node) error {
	if len(path) == 0 || root.Kind != yaml.MappingNode {
		return errors.New("invalid configuration key path")
	}
	parent := root
	for _, key := range path[:len(path)-1] {
		child := yamlNodeAtPath(parent, []string{key})
		if child == nil {
			child = ensureYAMLMapValue(parent, key)
		}
		if child.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a mapping", key)
		}
		parent = child
	}
	if value == nil {
		removeYAMLMapValue(parent, path[len(path)-1])
		return nil
	}
	copy := *value
	copy.Content = append([]*yaml.Node(nil), value.Content...)
	setYAMLNode(parent, path[len(path)-1], &copy)
	return nil
}
