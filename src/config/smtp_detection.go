package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"

	"gopkg.in/yaml.v3"
)

func SaveSMTPSettings(configPath, host string, port int, username, password, tlsMode, fromName, fromEmail string) error {
	if _, err := os.Stat(configPath); err != nil {
		return fmt.Errorf("inspect server configuration for SMTP settings: %w", err)
	}
	if host != "" && (port < 1 || port > 65535) {
		return errors.New("SMTP host and port are invalid")
	}
	if tlsMode != "auto" && tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none" {
		return errors.New("SMTP TLS mode is invalid")
	}
	var document yaml.Node
	_, loaded, err := readAreaDocumentForSave(configPath, "notifications.yml")
	if err != nil {
		return fmt.Errorf("read notification settings for SMTP: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(loaded); err != nil {
		return fmt.Errorf("parse notification settings for SMTP: %w", err)
	}
	document = *loaded
	root := document.Content[0]
	server := ensureYAMLMapValue(root, "server")
	notifications := ensureYAMLMapValue(server, "notifications")
	email := ensureYAMLMapValue(notifications, "email")
	smtp := ensureYAMLMapValue(email, "smtp")
	from := ensureYAMLMapValue(email, "from")
	setYAMLScalar(smtp, "host", host, "!!str")
	setYAMLScalar(smtp, "port", strconv.Itoa(port), "!!int")
	setYAMLScalar(smtp, "username", username, "!!str")
	if err := saveSMTPSecret(configPath, password); err != nil {
		return err
	}
	removeYAMLMapValue(smtp, "password")
	setYAMLScalar(smtp, "tls", tlsMode, "!!str")
	setYAMLScalar(from, "name", fromName, "!!str")
	setYAMLScalar(from, "email", fromEmail, "!!str")
	return saveAreaDocument(configPath, "notifications.yml", &document)
}

func SaveRateLimitSettings(configPath string, settings RateLimitConfig) error {
	if err := validateRateLimit(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	rateLimit := ensureYAMLMapValue(server, "rate_limit")
	setRateLimitYAML(rateLimit, "read", settings.Read)
	setRateLimitYAML(rateLimit, "write", settings.Write)
	setRateLimitYAML(rateLimit, "health", settings.Health)
	setRateLimitYAML(rateLimit, "strict", settings.Strict)
	setRateLimitYAML(rateLimit, "auth_failures", settings.AuthFailures)
	setYAMLScalar(rateLimit, "global_burst", strconv.Itoa(settings.GlobalBurst), "!!int")
	auth := ensureYAMLMapValue(rateLimit, "auth")
	setRateLimitYAML(auth, "login", settings.Auth.Login)
	setRateLimitYAML(auth, "password_reset", settings.Auth.PasswordReset)
	setRateLimitYAML(auth, "registration", settings.Auth.Registration)
	setRateLimitYAML(auth, "file_upload", settings.Auth.FileUpload)
	return saveAreaDocument(configPath, "security.yml", document)
}

func SaveGeoIPSettings(configPath string, settings GeoIPConfig) error {
	if err := validateGeoIP(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	geoIP := ensureYAMLMapValue(server, "geoip")
	setYAMLScalar(geoIP, "enabled", strconv.FormatBool(settings.Enabled), "!!bool")
	setYAMLSequence(geoIP, "deny_countries", settings.DenyCountries)
	setYAMLSequence(geoIP, "allow_countries", settings.AllowCountries)
	presets := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	presetNames := make([]string, 0, len(settings.Presets))
	for name := range settings.Presets {
		presetNames = append(presetNames, name)
	}
	sort.Strings(presetNames)
	for _, name := range presetNames {
		presets.Content = append(presets.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name},
			stringSequence(settings.Presets[name]),
		)
	}
	setYAMLNode(geoIP, "presets", presets)
	return saveAreaDocument(configPath, "security.yml", document)
}

func setYAMLSequence(parent *yaml.Node, key string, values []string) {
	setYAMLNode(parent, key, stringSequence(values))
}

func stringSequence(values []string) *yaml.Node {
	sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, value := range values {
		sequence.Content = append(sequence.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	return sequence
}

func setYAMLNode(parent *yaml.Node, key string, value *yaml.Node) {
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == key {
			parent.Content[index+1] = value
			return
		}
	}
	parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func setRateLimitYAML(parent *yaml.Node, key string, value RateLimitClassConfig) {
	class := ensureYAMLMapValue(parent, key)
	setYAMLScalar(class, "requests", strconv.Itoa(value.Requests), "!!int")
	setYAMLScalar(class, "window", strconv.Itoa(value.Window), "!!int")
}

func loadSMTPSecret(configPath string) (string, error) {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return "", err
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read secrets configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", fmt.Errorf("parse secrets configuration: %w", err)
	}
	return yamlPathValue(&document, "server", "notifications", "email", "smtp", "password"), nil
}

func migrateSMTPSecret(configPath string, document *yaml.Node) (string, error) {
	root := document.Content[0]
	server := ensureYAMLMapValue(root, "server")
	notifications := ensureYAMLMapValue(server, "notifications")
	email := ensureYAMLMapValue(notifications, "email")
	smtp := ensureYAMLMapValue(email, "smtp")
	legacyPassword := yamlMapValue(smtp, "password")
	secretPassword, err := loadSMTPSecret(configPath)
	if err != nil {
		return "", err
	}
	password := secretPassword
	if password == "" {
		password = legacyPassword
	}
	if legacyPassword != "" || password != secretPassword {
		if err := saveSMTPSecret(configPath, password); err != nil {
			return "", err
		}
		removeYAMLMapValue(smtp, "password")
		if err := saveYAMLConfig(configPath, document); err != nil {
			return "", err
		}
	}
	return password, nil
}

func saveSMTPSecret(configPath, password string) error {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	var document yaml.Node
	data, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read secrets configuration for SMTP password: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) && password == "" {
		return nil
	}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse secrets configuration for SMTP password: %w", err)
		}
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := document.Content[0]
	server := ensureYAMLMapValue(root, "server")
	notifications := ensureYAMLMapValue(server, "notifications")
	email := ensureYAMLMapValue(notifications, "email")
	smtp := ensureYAMLMapValue(email, "smtp")
	if password == "" {
		removeYAMLMapValue(smtp, "password")
	} else {
		setYAMLScalar(smtp, "password", password, "!!str")
	}
	return saveYAMLConfig(secretPath, &document)
}

func secureExistingSecretsFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect secrets configuration: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("secrets configuration must be a regular file")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("secure secrets configuration: %w", err)
		}
	}
	return nil
}

func yamlPathValue(document *yaml.Node, path ...string) string {
	if len(document.Content) == 0 {
		return ""
	}
	node := document.Content[0]
	for _, key := range path {
		node = yamlMapNode(node, key)
		if node == nil {
			return ""
		}
	}
	return node.Value
}

func yamlMapValue(node *yaml.Node, key string) string {
	value := yamlMapNode(node, key)
	if value == nil {
		return ""
	}
	return value.Value
}

func yamlMapNode(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func removeYAMLMapValue(node *yaml.Node, key string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			return
		}
	}
}

func saveYAMLConfig(configPath string, document *yaml.Node) (resultErr error) {
	var output bytes.Buffer
	if filepath.Base(configPath) == "server.yml" {
		if _, err := os.Lstat(configPath); errors.Is(err, os.ErrNotExist) {
			output.WriteString("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n")
		} else if err != nil {
			return fmt.Errorf("inspect server configuration before saving: %w", err)
		}
	}
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("encode server configuration: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("finish server configuration encoding: %w", err)
	}
	if runtime.GOOS == "windows" {
		if err := os.WriteFile(configPath, output.Bytes(), 0600); err != nil {
			return fmt.Errorf("save server configuration: %w", err)
		}
		return nil
	}
	file, err := os.CreateTemp(filepath.Dir(configPath), ".server.yml-*")
	if err != nil {
		return fmt.Errorf("create temporary server configuration: %w", err)
	}
	tempPath := file.Name()
	defer func() {
		if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary server configuration: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("secure temporary server configuration: %w", err), file.Close())
	}
	if _, err := file.Write(output.Bytes()); err != nil {
		return errors.Join(fmt.Errorf("write server configuration: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync server configuration: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close server configuration: %w", err)
	}
	if err := os.Rename(tempPath, configPath); err != nil {
		return fmt.Errorf("replace server configuration: %w", err)
	}
	return nil
}

func ensureYAMLMapValue(node *yaml.Node, key string) *yaml.Node {
	if node.Kind != yaml.MappingNode {
		node.Kind = yaml.MappingNode
		node.Tag = "!!map"
		node.Content = nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			if node.Content[i+1].Kind != yaml.MappingNode {
				node.Content[i+1] = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			return node.Content[i+1]
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valueNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	node.Content = append(node.Content, keyNode, valueNode)
	return valueNode
}

func setYAMLScalar(node *yaml.Node, key, value, tag string) {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
			return
		}
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value})
}
