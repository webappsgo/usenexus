package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

// ReadSharedSecretValues returns server secret values as JSON for encrypted database storage.
func ReadSharedSecretValues(configPath string) (map[string]string, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	return readSharedSecretValues(configPath)
}

func readSharedSecretValues(configPath string) (map[string]string, error) {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read secrets.yml for cluster sync: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets.yml for cluster sync: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return nil, fmt.Errorf("validate secrets.yml for cluster sync: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("secrets.yml must contain a mapping")
	}
	values := make(map[string]string)
	root := document.Content[0]
	for _, section := range []string{"server", "notify", "db"} {
		node := yamlMapNode(root, section)
		if node == nil {
			continue
		}
		if err := flattenSharedSecrets(node, section, values); err != nil {
			return nil, err
		}
	}
	return values, nil
}

// ReadEncryptedSharedSecretValues reads and encrypts secrets under one key lock.
func ReadEncryptedSharedSecretValues(configPath string) (map[string]string, error) {
	_, encrypted, err := ReadSharedSecretState(configPath)
	return encrypted, err
}

// EncryptSharedSecretValuesLocked encrypts parsed secret values while the caller holds EncryptionKeyMu.
func EncryptSharedSecretValuesLocked(configPath string, values map[string]string) (map[string]string, error) {
	keyText, exists, err := currentEncryptionKey(configPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("active encryption key is unavailable for cluster secrets")
	}
	key, err := decodeActiveEncryptionKey(keyText)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return EncryptSharedSecretValuesWithKey(values, key)
}

// EncryptSharedSecretValuesWithKey encrypts secret JSON values under a supplied 32-byte key.
func EncryptSharedSecretValuesWithKey(values map[string]string, key []byte) (map[string]string, error) {
	if len(key) != 32 {
		return nil, errors.New("shared secret encryption requires a 32-byte key")
	}
	encrypted := make(map[string]string, len(values))
	for path, value := range values {
		ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
		if err != nil {
			return nil, fmt.Errorf("encrypt shared secret %s: %w", path, err)
		}
		encrypted[path] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	}
	return encrypted, nil
}

// ReadSharedSecretState reads plaintext JSON and encrypted database values under one key lock.
func ReadSharedSecretState(configPath string) (map[string]string, map[string]string, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	values, err := readSharedSecretValues(configPath)
	if err != nil {
		return nil, nil, err
	}
	keyText, exists, err := currentEncryptionKey(configPath)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, errors.New("active encryption key is unavailable for cluster secrets")
	}
	key, err := decodeActiveEncryptionKey(keyText)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	encrypted := make(map[string]string, len(values))
	for path, value := range values {
		ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
		if err != nil {
			return nil, nil, fmt.Errorf("encrypt shared secret %s: %w", path, err)
		}
		encrypted[path] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	}
	return values, encrypted, nil
}

// ReadEncryptionKeyVersion reads the local key version without exposing key material.
func ReadEncryptionKeyVersion(configPath string) (int, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return 0, err
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return 0, errors.New("secrets.yml is invalid")
	}
	value := yamlMapValue(canonicalSecretSection(document.Content[0], "security"), "encryption_key_version")
	version, err := strconv.Atoi(value)
	if err != nil || version < 1 {
		return 0, errors.New("local encryption key version is invalid")
	}
	return version, nil
}

// DecryptSharedSecretValues decrypts database ciphertext into JSON values for local YAML application.
func DecryptSharedSecretValues(configPath string, values map[string]string) (map[string]string, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	return decryptSharedSecretValuesLocked(configPath, values)
}

// DecryptSharedSecretValuesLocked decrypts values while the caller holds EncryptionKeyMu.
func DecryptSharedSecretValuesLocked(configPath string, values map[string]string) (map[string]string, error) {
	return decryptSharedSecretValuesLocked(configPath, values)
}

func decryptSharedSecretValuesLocked(configPath string, values map[string]string) (map[string]string, error) {
	keyText, exists, err := currentEncryptionKey(configPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("active encryption key is unavailable for cluster secrets")
	}
	key, err := decodeActiveEncryptionKey(keyText)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	decrypted := make(map[string]string, len(values))
	for path, value := range values {
		encoded := strings.TrimPrefix(value, "enc:v1:")
		if encoded == value {
			return nil, fmt.Errorf("shared secret %s has an unsupported encrypted format", path)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("shared secret %s has invalid encoding", path)
		}
		plaintext, err := secretcrypt.Decrypt(key, ciphertext)
		if err != nil {
			return nil, fmt.Errorf("decrypt shared secret %s: %w", path, err)
		}
		decrypted[path] = string(plaintext)
		clear(plaintext)
	}
	return decrypted, nil
}

// SharedSecretValuesFromData parses only server secret fields from secrets.yml bytes.
func SharedSecretValuesFromData(data []byte) (map[string]string, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("parse secrets.yml for cluster sync: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return nil, fmt.Errorf("validate secrets.yml for cluster sync: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("secrets.yml must contain a mapping")
	}
	values := make(map[string]string)
	root := document.Content[0]
	for _, section := range []string{"server", "notify"} {
		node := yamlMapNode(root, section)
		if node == nil {
			continue
		}
		if err := flattenSharedSecrets(node, section, values); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func decodeActiveEncryptionKey(value string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("active encryption key is malformed")
	}
	return key, nil
}

func flattenSharedSecrets(node *yaml.Node, path string, values map[string]string) error {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			childPath := path + "." + node.Content[index].Value
			if childPath == "server.security.encryption_key_rotation" {
				continue
			}
			if isSecretConfigPath(childPath) && childPath != "server.security.encryption_key" {
				if err := encodeSharedSecret(node.Content[index+1], childPath, values); err != nil {
					return err
				}
				continue
			}
			if !isConfigPathOrChild(childPath, "server.security.encryption_key") && !isConfigPathOrChild(childPath, "server.security.encryption_key_version") {
				if err := flattenSharedSecrets(node.Content[index+1], childPath, values); err != nil {
					return err
				}
			}
		}
	} else if node.Kind == yaml.SequenceNode {
		fields := providerSecretFields(path)
		if len(fields) > 0 {
			for _, field := range fields {
				items := make([]providerSecretValue, 0, len(node.Content))
				for _, provider := range node.Content {
					name := yamlMapValue(provider, "name")
					value := yamlMapValue(provider, field)
					if name != "" && value != "" {
						items = append(items, providerSecretValue{Name: name, Value: value})
					}
				}
				if len(items) > 0 {
					encoded, err := json.Marshal(items)
					if err != nil {
						return fmt.Errorf("encode shared provider secrets %s: %w", path, err)
					}
					values[path+"[]."+field] = string(encoded)
				}
			}
			return nil
		}
		for _, child := range node.Content {
			if err := flattenSharedSecrets(child, path, values); err != nil {
				return err
			}
		}
	}
	return nil
}

func encodeSharedSecret(node *yaml.Node, path string, values map[string]string) error {
	var value any
	if err := node.Decode(&value); err != nil {
		return fmt.Errorf("decode shared secret %s: %w", path, err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode shared secret %s: %w", path, err)
	}
	values[path] = string(encoded)
	return nil
}

// WriteSharedSecretValues atomically applies cluster secrets while preserving existing YAML comments.
func WriteSharedSecretValues(configPath string, values map[string]string) error {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	return writeSharedSecretValuesLocked(configPath, values)
}

func writeSharedSecretValuesLocked(configPath string, values map[string]string) error {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("server: {}\n")
	} else if err != nil {
		return fmt.Errorf("read secrets.yml before cluster sync: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse secrets.yml before cluster sync: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return fmt.Errorf("validate secrets.yml before cluster sync: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets.yml must contain a mapping")
	}
	if err := applySharedSecretValues(document.Content[0], values); err != nil {
		return err
	}
	return saveYAMLConfigLocally(path, &document)
}

func applySharedSecretValues(root *yaml.Node, values map[string]string) error {
	server := ensureYAMLMapValue(root, "server")
	notify := ensureYAMLMapValue(root, "notify")
	current := make(map[string]struct{})
	if err := collectSharedSecretPaths(server, "server", current); err != nil {
		return err
	}
	if err := collectSharedSecretPaths(notify, "notify", current); err != nil {
		return err
	}
	for key := range current {
		if _, exists := values[key]; !exists {
			if providerSecret, ok := providerSecretPath(key); ok {
				clearProviderSecretValues(server, providerSecret.path, providerSecret.field)
			} else if strings.HasPrefix(key, "notify.") {
				removeYAMLNodePath(notify, strings.Split(strings.TrimPrefix(key, "notify."), "."))
			} else {
				removeYAMLNodePath(server, strings.Split(strings.TrimPrefix(key, "server."), "."))
			}
		}
	}
	for key, encoded := range values {
		if key == "server.security.encryption_key" || key == "server.security.encryption_key_version" || key == "server.security.encryption_key_rotation" {
			continue
		}
		if providerSecret, ok := providerSecretPath(key); ok {
			if err := applyProviderSecretValues(server, providerSecret.path, providerSecret.field, encoded); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(key, "server.") && !strings.HasPrefix(key, "notify.") || !isSecretConfigPath(key) {
			return fmt.Errorf("cluster secret key %q is invalid", key)
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			return fmt.Errorf("decode cluster secret %s: %w", key, err)
		}
		var node yaml.Node
		if err := node.Encode(value); err != nil {
			return fmt.Errorf("encode cluster secret %s: %w", key, err)
		}
		if strings.HasPrefix(key, "notify.") {
			setYAMLNodePath(notify, strings.Split(strings.TrimPrefix(key, "notify."), "."), &node)
		} else {
			setYAMLNodePath(server, strings.Split(strings.TrimPrefix(key, "server."), "."), &node)
		}
	}
	return nil
}

type encryptionKeyHandoff struct {
	Key     string `json:"key"`
	Version int    `json:"version"`
}

// EncryptClusterEncryptionKeyHandoff wraps a replacement key for peers that still hold current.
func EncryptClusterEncryptionKeyHandoff(current, replacement []byte, version int) (string, error) {
	if len(current) != 32 || len(replacement) != 32 || version < 2 {
		return "", errors.New("cluster encryption key handoff requires two 32-byte keys and a valid version")
	}
	payload, err := json.Marshal(encryptionKeyHandoff{Key: base64.StdEncoding.EncodeToString(replacement), Version: version})
	if err != nil {
		return "", err
	}
	ciphertext, err := secretcrypt.Encrypt(current, payload)
	clear(payload)
	if err != nil {
		return "", err
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// ApplyClusterEncryptionKeyHandoff changes the key and all shared secrets in one file replacement.
func ApplyClusterEncryptionKeyHandoff(configPath, handoff string, expectedVersion int64, encryptedSecrets map[string]string) (int, error) {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	currentText, exists, err := currentEncryptionKey(configPath)
	if err != nil || !exists {
		if err == nil {
			err = errors.New("active encryption key is unavailable for cluster handoff")
		}
		return 0, err
	}
	current, err := decodeActiveEncryptionKey(currentText)
	if err != nil {
		return 0, err
	}
	defer clear(current)
	encoded := strings.TrimPrefix(handoff, "enc:v1:")
	if encoded == handoff {
		return 0, errors.New("cluster encryption key handoff has an unsupported format")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return 0, errors.New("cluster encryption key handoff has invalid encoding")
	}
	payload, err := secretcrypt.Decrypt(current, ciphertext)
	if err != nil {
		return 0, errors.New("cluster encryption key handoff cannot be decrypted")
	}
	defer clear(payload)
	var state encryptionKeyHandoff
	if err := json.Unmarshal(payload, &state); err != nil || state.Version < 2 || int64(state.Version) != expectedVersion {
		return 0, errors.New("cluster encryption key handoff is malformed")
	}
	replacement, err := decodeActiveEncryptionKey(state.Key)
	if err != nil {
		return 0, err
	}
	defer clear(replacement)
	decrypted := make(map[string]string, len(encryptedSecrets))
	for key, value := range encryptedSecrets {
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil || value == strings.TrimPrefix(value, "enc:v1:") {
			return 0, fmt.Errorf("shared secret %s has invalid encrypted encoding", key)
		}
		plain, err := secretcrypt.Decrypt(replacement, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("decrypt rotated shared secret %s: %w", key, err)
		}
		decrypted[key] = string(plain)
		clear(plain)
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read secrets.yml for cluster key handoff: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return 0, fmt.Errorf("parse secrets.yml for cluster key handoff: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return 0, errors.New("secrets.yml is invalid for cluster key handoff")
	}
	if err := applySharedSecretValues(document.Content[0], decrypted); err != nil {
		return 0, err
	}
	security := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security")
	setYAMLScalar(security, "encryption_key", state.Key, "!!str")
	setYAMLScalar(security, "encryption_key_version", strconv.Itoa(state.Version), "!!int")
	stagedPath := filepath.Join(filepath.Dir(path), "secrets.yml.new")
	if stagedKey, stagedVersion, stagedErr := ReadStagedEncryptionKey(configPath); stagedErr == nil {
		if stagedVersion != state.Version || !bytes.Equal(stagedKey, replacement) {
			clear(stagedKey)
			return 0, errors.New("an unrelated staged encryption key rotation blocks the cluster handoff")
		}
		clear(stagedKey)
	} else if !errors.Is(stagedErr, os.ErrNotExist) {
		return 0, fmt.Errorf("inspect staged secrets.yml before cluster handoff: %w", stagedErr)
	}
	if err := saveYAMLConfigLocally(stagedPath, &document); err != nil {
		return 0, err
	}
	if err := ActivateEncryptionKeyRotation(configPath); err != nil {
		return 0, fmt.Errorf("activate cluster encryption key handoff: %w", err)
	}
	return state.Version, nil
}

func collectSharedSecretPaths(node *yaml.Node, path string, values map[string]struct{}) error {
	if node.Kind == yaml.SequenceNode {
		if _, ok := providerSecretField(path); ok {
			for _, field := range providerSecretFields(path) {
				values[path+"[]."+field] = struct{}{}
			}
			return nil
		}
		for _, child := range node.Content {
			if err := collectSharedSecretPaths(child, path, values); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		childPath := path + "." + key
		if childPath == "server.security.encryption_key_rotation" {
			continue
		}
		if isSecretConfigPath(childPath) && childPath != "server.security.encryption_key" {
			values[childPath] = struct{}{}
			continue
		}
		if !isConfigPathOrChild(childPath, "server.security.encryption_key") && !isConfigPathOrChild(childPath, "server.security.encryption_key_version") {
			if err := collectSharedSecretPaths(node.Content[index+1], childPath, values); err != nil {
				return err
			}
		}
	}
	return nil
}

type providerSecretValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type providerSecretLocation struct {
	path  string
	field string
}

func providerSecretFields(path string) []string {
	switch path {
	case "server.auth.oidc.providers":
		return []string{"client_secret"}
	case "server.auth.ldap.providers":
		return []string{"bind_password"}
	case "server.auth.saml.providers":
		return []string{"sp_private_key_pem", "sp_private_key_pem_next"}
	default:
		return nil
	}
}

func providerSecretField(path string) (string, bool) {
	fields := providerSecretFields(path)
	return "", len(fields) > 0
}

func providerSecretPath(key string) (providerSecretLocation, bool) {
	for _, path := range []string{"server.auth.oidc.providers", "server.auth.ldap.providers", "server.auth.saml.providers"} {
		for _, field := range providerSecretFields(path) {
			if key == path+"[]."+field {
				return providerSecretLocation{path: path, field: field}, true
			}
		}
	}
	return providerSecretLocation{}, false
}

func providerSequence(root *yaml.Node, path string, create bool) *yaml.Node {
	parts := strings.Split(strings.TrimPrefix(path, "server."), ".")
	parent := root
	for _, part := range parts[:len(parts)-1] {
		if create {
			parent = ensureYAMLMapValue(parent, part)
		} else {
			parent = yamlMapNode(parent, part)
		}
		if parent == nil {
			return nil
		}
	}
	sequence := yamlMapNode(parent, parts[len(parts)-1])
	if sequence == nil && create {
		sequence = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		setYAMLNode(parent, parts[len(parts)-1], sequence)
	}
	if sequence != nil && sequence.Kind != yaml.SequenceNode {
		return nil
	}
	return sequence
}

func applyProviderSecretValues(root *yaml.Node, path, field, encoded string) error {
	var values []providerSecretValue
	if err := json.Unmarshal([]byte(encoded), &values); err != nil {
		return fmt.Errorf("decode shared provider secret %s: %w", path+"[]."+field, err)
	}
	sequence := providerSequence(root, path, true)
	if sequence == nil {
		return fmt.Errorf("secrets.yml provider path %s must be a sequence", path)
	}
	for _, item := range values {
		if strings.TrimSpace(item.Name) == "" {
			return fmt.Errorf("shared provider secret %s has an empty provider name", path)
		}
		var provider *yaml.Node
		for _, child := range sequence.Content {
			if yamlMapValue(child, "name") == item.Name {
				provider = child
				break
			}
		}
		if provider == nil {
			provider = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			name := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item.Name}
			setYAMLNode(provider, "name", name)
			sequence.Content = append(sequence.Content, provider)
		}
		setYAMLNode(provider, field, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item.Value})
	}
	return nil
}

func clearProviderSecretValues(root *yaml.Node, path, field string) {
	sequence := providerSequence(root, path, false)
	if sequence == nil {
		return
	}
	for _, provider := range sequence.Content {
		removeYAMLNodePath(provider, []string{field})
	}
}

func removeYAMLNodePath(node *yaml.Node, path []string) {
	if node == nil || node.Kind != yaml.MappingNode || len(path) == 0 {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			return
		}
		removeYAMLNodePath(node.Content[index+1], path[1:])
		return
	}
}
