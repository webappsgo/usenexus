package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var areaFileByServerSection = map[string]string{
	"branding": "branding.yml", "seo": "branding.yml", "pages": "pages.yml",
	"contact": "contact.yml", "privacy": "privacy.yml", "compliance": "privacy.yml",
	"tracking": "privacy.yml", "security": "security.yml", "rate_limit": "security.yml",
	"geoip": "security.yml", "limits": "security.yml", "metrics": "metrics.yml",
	"tokens": "security.yml", "notifications": "notifications.yml", "tor": "tor.yml",
	"i2p": "i2p.yml", "logs": "logs.yml", "maintenance": "maintenance.yml",
	"scheduler": "maintenance.yml", "update": "maintenance.yml", "backup": "maintenance.yml",
	"restore": "maintenance.yml", "import": "maintenance.yml", "auth": "accounts.yml",
	"users": "accounts.yml", "auto_update": "maintenance.yml", "orgs": "accounts.yml",
	"session": "accounts.yml", "admin": "accounts.yml", "csrf": "web.yml",
	"url_detection": "web.yml", "public_origin": "web.yml", "compression": "web.yml", "healthz": "web.yml",
	"i18n": "web.yml", "web": "web.yml", "admin_path": "accounts.yml",
}

// AreaValues decodes one area file into canonical dotted keys with JSON values.
func AreaValues(filename string, data []byte) (map[string]string, error) {
	if filepath.Base(filename) == "secrets.yml" {
		return nil, errors.New("credentials cannot be synchronized as configuration values")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("area file must contain a YAML mapping")
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return nil, err
	}
	normalizeLegacyOverlaySections(&document)
	values := make(map[string]string)
	if err := flattenAreaNode(document.Content[0], "", filename, values); err != nil {
		return nil, err
	}
	return values, nil
}

func flattenAreaNode(node *yaml.Node, prefix, filename string, values map[string]string) error {
	if node.Kind == yaml.MappingNode && len(node.Content) > 0 {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if err := flattenAreaNode(node.Content[index+1], path, filename, values); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Tag == "!!null" {
		return nil
	}
	if prefix == "" || !IsSharedConfigPath(prefix) {
		return nil
	}
	var value any
	if err := node.Decode(&value); err != nil {
		return fmt.Errorf("decode %s: %w", prefix, err)
	}
	value = stripSecretFields(value)
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", prefix, err)
	}
	values[prefix] = string(encoded)
	return nil
}

// IsSharedConfigPath reports whether a canonical dotted key belongs in Config Sync.
func IsSharedConfigPath(path string) bool {
	path = strings.Trim(strings.TrimSpace(path), ".")
	if path == "" || isConfigPathOrChild(path, "server.cluster") || isConfigPathOrChild(path, "server.port") || isConfigPathOrChild(path, "server.address") || isConfigPathOrChild(path, "server.fqdn") || isConfigPathOrChild(path, "server.mode") || isConfigPathOrChild(path, "server.api_version") || isConfigPathOrChild(path, "server.baseurl") || isConfigPathOrChild(path, "server.pidfile") || isConfigPathOrChild(path, "server.daemonize") || isConfigPathOrChild(path, "db") || isConfigPathOrChild(path, "server.database") || isConfigPathOrChild(path, "server.cache") || isConfigPathOrChild(path, "server.ssl") || isConfigPathOrChild(path, "server.trusted_proxies") || isConfigPathOrChild(path, "debug") || isConfigPathOrChild(path, "database") || path == "server" {
		return false
	}
	if isConfigPathOrChild(path, "debug") || strings.HasPrefix(path, "server.debug") || strings.HasPrefix(path, "server.operator_token") {
		return false
	}
	return !isSecretConfigPath(path)
}

func isSecretConfigPath(path string) bool {
	last := strings.ToLower(path[strings.LastIndex(path, ".")+1:])
	for _, field := range []string{"password", "token", "secret", "credential", "private_key", "privatekey", "api_key", "apikey", "bind_password", "client_secret", "sp_private_key_pem", "encryption_key"} {
		if last == field || strings.HasSuffix(last, "_"+field) {
			return true
		}
	}
	if strings.HasSuffix(last, "_key") || strings.HasSuffix(last, "_secret") || strings.HasSuffix(last, "_token") || strings.HasSuffix(last, "_password") || strings.Contains(strings.ToLower(path), ".auth.tokens.") || strings.HasSuffix(strings.ToLower(path), ".auth.tokens") || strings.HasSuffix(strings.ToLower(path), ".dns_credentials") {
		return true
	}
	lowerPath := strings.ToLower(path)
	if strings.Contains(lowerPath, "webhook") && (last == "url" || last == "endpoint" || last == "endpoint_url") {
		return true
	}
	return false
}

func isConfigPathOrChild(path, parent string) bool {
	return path == parent || strings.HasPrefix(path, parent+".")
}

func stripSecretFields(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for key, child := range typed {
			if isSecretConfigPath(key) {
				continue
			}
			clean[key] = stripSecretFields(child)
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for index, child := range typed {
			clean[index] = stripSecretFields(child)
		}
		return clean
	default:
		return value
	}
}

// AreaFileForConfigKey returns the canonical area file for a shared dotted key.
func AreaFileForConfigKey(path string) (string, bool) {
	if !IsSharedConfigPath(path) {
		return "", false
	}
	parts := strings.Split(path, ".")
	if len(parts) == 0 {
		return "", false
	}
	if parts[0] == "assets" {
		return "", false
	}
	if parts[0] == "server" {
		if len(parts) < 2 {
			return "", false
		}
		return areaFileByServerSection[parts[1]], areaFileByServerSection[parts[1]] != ""
	}
	switch parts[0] {
	case "notify":
		return "notifications.yml", true
	case "tor":
		return "tor.yml", true
	case "i2p":
		return "i2p.yml", true
	case "web":
		if len(parts) > 1 && parts[1] == "ui" {
			return "branding.yml", true
		}
		return "web.yml", true
	case "cli":
		return "maintenance.yml", true
	case "users", "auth":
		return "accounts.yml", true
	case "data":
		return "security.yml", true
	case "database":
		return "", false
	default:
		return "app.yml", true
	}
}

// AreaFileData serializes synchronized JSON values into one YAML area file.
func AreaFileData(filename string, values map[string]string) ([]byte, error) {
	values = canonicalizeOverlayConfigValues(values)
	document := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	keys := make([]string, 0, len(values))
	for path := range values {
		keys = append(keys, path)
	}
	sort.Strings(keys)
	for _, path := range keys {
		encoded := values[path]
		owner, ok := AreaFileForConfigKey(path)
		if !ok || owner != filename {
			continue
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			return nil, fmt.Errorf("decode synchronized value %s: %w", path, err)
		}
		valueNode := &yaml.Node{}
		if err := valueNode.Encode(value); err != nil {
			return nil, fmt.Errorf("encode synchronized value %s: %w", path, err)
		}
		setYAMLNodePath(document.Content[0], strings.Split(path, "."), valueNode)
	}
	return yaml.Marshal(document)
}

func canonicalizeOverlayConfigValues(values map[string]string) map[string]string {
	canonical := make(map[string]string, len(values))
	for path, value := range values {
		if strings.HasPrefix(path, "server.tor.") || strings.HasPrefix(path, "server.i2p.") {
			continue
		}
		canonical[path] = value
	}
	for path, value := range values {
		switch {
		case strings.HasPrefix(path, "server.tor."):
			key := strings.TrimPrefix(path, "server.")
			if _, exists := canonical[key]; !exists {
				canonical[key] = value
			}
		case strings.HasPrefix(path, "server.i2p."):
			key := strings.TrimPrefix(path, "server.")
			if _, exists := canonical[key]; !exists {
				canonical[key] = value
			}
		}
	}
	return canonical
}

func setYAMLNodePath(node *yaml.Node, path []string, value *yaml.Node) {
	if len(path) == 1 {
		setYAMLNode(node, path[0], value)
		return
	}
	setYAMLNodePath(ensureYAMLMapValue(node, path[0]), path[1:], value)
}

// ReadMergedSharedConfigValues reads the server and sorted drop-in view, excluding local and secret keys.
func ReadMergedSharedConfigValues(configPath string) (map[string]string, error) {
	data, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("server: {}\n")
	} else if err != nil {
		return nil, err
	}
	defaults, err := yaml.Marshal(Default())
	if err != nil {
		return nil, err
	}
	var defaultDocument, serverDocument yaml.Node
	if err := yaml.Unmarshal(defaults, &defaultDocument); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, &serverDocument); err != nil {
		return nil, err
	}
	if len(defaultDocument.Content) == 0 || len(serverDocument.Content) == 0 {
		return nil, errors.New("configuration must contain a YAML mapping")
	}
	mergeYAMLNode(defaultDocument.Content[0], serverDocument.Content[0])
	combined, err := yaml.Marshal(&defaultDocument)
	if err != nil {
		return nil, err
	}
	merged, _, err := mergeDropIns(configPath, combined)
	if err != nil {
		return nil, err
	}
	return AreaValues("app.yml", merged)
}

// WriteSharedAreaValues atomically rewrites every shared area file from database values.
func WriteSharedAreaValues(configPath string, values map[string]string) error {
	const files = "branding.yml web.yml pages.yml contact.yml privacy.yml security.yml logs.yml metrics.yml notifications.yml tor.yml i2p.yml maintenance.yml accounts.yml app.yml"
	directory, _, err := dropInDirectory(configPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	for _, filename := range strings.Fields(files) {
		data, err := AreaFileData(filename, values)
		if err != nil {
			return err
		}
		document := &yaml.Node{}
		if err := yaml.Unmarshal(data, document); err != nil {
			return err
		}
		path := filepath.Join(directory, filename)
		if err := saveYAMLConfig(path, document); err != nil {
			return err
		}
		if err := os.Chmod(path, 0600); err != nil {
			return err
		}
	}
	return nil
}

func ReadAssetValues(configDir string) (map[string]string, error) {
	assetsDir := filepath.Join(configDir, "assets")
	entries, err := os.ReadDir(assetsDir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !validConfigAssetName(name) {
			continue
		}
		path := filepath.Join(assetsDir, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 2*1024*1024 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(map[string]string{"content": base64.StdEncoding.EncodeToString(data)})
		if err != nil {
			return nil, err
		}
		values["assets."+name] = string(encoded)
	}
	return values, nil
}

func WriteAssetValues(configDir string, values map[string]string) (resultErr error) {
	assetsDir := filepath.Join(configDir, "assets")
	if err := os.MkdirAll(assetsDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(assetsDir, 0700); err != nil {
		return err
	}
	rows := make(map[string]struct{})
	for key, value := range values {
		if !strings.HasPrefix(key, "assets.") {
			continue
		}
		name := strings.TrimPrefix(key, "assets.")
		if !validConfigAssetName(name) {
			continue
		}
		rows[name] = struct{}{}
		var record struct {
			Content string `json:"content"`
			Deleted bool   `json:"deleted"`
		}
		if err := json.Unmarshal([]byte(value), &record); err != nil {
			return fmt.Errorf("decode synchronized asset %s: %w", name, err)
		}
		path := filepath.Join(assetsDir, name)
		if record.Deleted {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		content, err := base64.StdEncoding.DecodeString(record.Content)
		if err != nil || len(content) > 2*1024*1024 {
			return fmt.Errorf("synchronized asset %s has invalid content", name)
		}
		file, err := os.CreateTemp(assetsDir, ".asset-*")
		if err != nil {
			return err
		}
		tempPath := file.Name()
		defer func() {
			if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary synchronized asset: %w", err))
			}
		}()
		if err := file.Chmod(0600); err != nil {
			return errors.Join(err, file.Close())
		}
		if _, err := file.Write(content); err != nil {
			return errors.Join(err, file.Close())
		}
		if err := file.Sync(); err != nil {
			return errors.Join(err, file.Close())
		}
		if err := file.Close(); err != nil {
			return err
		}
		if err := os.Rename(tempPath, path); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(assetsDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !validConfigAssetName(name) {
			continue
		}
		if _, exists := rows[name]; !exists {
			if err := os.Remove(filepath.Join(assetsDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func validConfigAssetName(name string) bool {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return true
	default:
		return false
	}
}

func IsAssetTombstone(value string) bool {
	var record struct {
		Deleted bool `json:"deleted"`
	}
	return json.Unmarshal([]byte(value), &record) == nil && record.Deleted
}

func AssetTombstoneValue() string { return `{"deleted":true}` }
