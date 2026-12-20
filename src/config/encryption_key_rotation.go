package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

// EncryptionKeyMu serializes encryption-key readers and writers with rotation.
var EncryptionKeyMu sync.Mutex

// currentEncryptionKey reads the active key while the caller holds EncryptionKeyMu.
func currentEncryptionKey(configPath string) (string, bool, error) {
	if strings.TrimSpace(configPath) == "" {
		return "", false, errors.New("server configuration path is required")
	}
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return "", false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read current encryption key: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", false, fmt.Errorf("parse current encryption key: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return "", false, fmt.Errorf("validate current encryption key: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return "", false, errors.New("secrets.yml must contain a mapping")
	}
	value := yamlMapValue(canonicalSecretSection(document.Content[0], "security"), "encryption_key")
	return value, value != "", nil
}

// StageEncryptionKeyRotation writes a protected replacement secrets document
// without activating the new key. The caller must durably wrap the old key
// before calling ActivateEncryptionKeyRotation.
func StageEncryptionKeyRotation(configPath string, current, replacement []byte, version int) error {
	if len(current) != 32 || len(replacement) != 32 || version < 1 {
		return errors.New("encryption key rotation requires two 32-byte keys and a positive version")
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	stagedPath := filepath.Join(filepath.Dir(configPath), "secrets.yml.new")
	if _, err := os.Lstat(stagedPath); err == nil {
		return errors.New("a staged secrets.yml rotation already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged secrets.yml: %w", err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		return fmt.Errorf("read secrets.yml for encryption key rotation: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse secrets.yml for encryption key rotation: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return fmt.Errorf("validate secrets.yml for encryption key rotation: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets.yml must contain a mapping")
	}
	security := canonicalSecretSection(document.Content[0], "security")
	canonicalSecretSection(document.Content[0], "auth")
	canonicalSecretSection(document.Content[0], "auth")
	if security == nil {
		security = ensureYAMLMapValue(document.Content[0], "security")
	}
	stored, err := base64.StdEncoding.DecodeString(yamlMapValue(security, "encryption_key"))
	if err != nil || len(stored) != 32 || !bytes.Equal(stored, current) {
		return errors.New("loaded encryption key does not match secrets.yml")
	}
	if err := reencryptYAMLSecrets(document.Content[0], current, replacement); err != nil {
		return err
	}
	setYAMLScalar(security, "encryption_key", base64.StdEncoding.EncodeToString(replacement), "!!str")
	setYAMLScalar(security, "encryption_key_version", fmt.Sprint(version), "!!int")
	return saveYAMLConfig(filepath.Join(filepath.Dir(configPath), "secrets.yml.new"), &document)
}

// ActivateEncryptionKeyRotation atomically installs the staged secrets file.
func ActivateEncryptionKeyRotation(configPath string) error {
	staged := filepath.Join(filepath.Dir(configPath), "secrets.yml.new")
	active := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	info, err := os.Lstat(staged)
	if err != nil {
		return fmt.Errorf("inspect staged secrets.yml: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("staged secrets.yml must be a regular mode-0600 file")
	}
	if err := os.Rename(staged, active); err != nil {
		return fmt.Errorf("activate staged encryption key: %w", err)
	}
	directory, err := os.Open(filepath.Dir(active))
	if err != nil {
		return fmt.Errorf("open secrets directory after rotation: %w", err)
	}
	if err := directory.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync secrets directory after rotation: %w", err), directory.Close())
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("close secrets directory after rotation: %w", err)
	}
	return nil
}

// ReadStagedEncryptionKey reads only the key and version from the protected
// staged secrets file, allowing startup recovery to finish activation.
func ReadStagedEncryptionKey(configPath string) ([]byte, int, error) {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml.new")
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, 0, errors.New("staged secrets.yml must be a regular mode-0600 file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read staged secrets.yml: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, 0, fmt.Errorf("parse staged secrets.yml: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return nil, 0, fmt.Errorf("validate staged secrets.yml: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, 0, errors.New("staged secrets.yml must contain a mapping")
	}
	security := canonicalSecretSection(document.Content[0], "security")
	key, err := base64.StdEncoding.DecodeString(yamlMapValue(security, "encryption_key"))
	if err != nil || len(key) != 32 {
		return nil, 0, errors.New("staged encryption key is malformed")
	}
	version, err := strconv.Atoi(yamlMapValue(security, "encryption_key_version"))
	if err != nil || version < 2 {
		clear(key)
		return nil, 0, errors.New("staged encryption key version is malformed")
	}
	return key, version, nil
}

func canonicalSecretSection(root *yaml.Node, section string) *yaml.Node {
	canonical := yamlMapNode(root, section)
	server := yamlMapNode(root, "server")
	legacy := yamlMapNode(server, section)
	if canonical == nil && legacy != nil {
		setYAMLNode(root, section, legacy)
		removeYAMLMapValue(server, section)
		return legacy
	}
	if canonical != nil && legacy != nil && canonical.Kind == yaml.MappingNode && legacy.Kind == yaml.MappingNode {
		mergeYAMLNodeMissing(canonical, legacy)
		removeYAMLMapValue(server, section)
	}
	return canonical
}

func reencryptYAMLSecrets(node *yaml.Node, current, replacement []byte) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && len(node.Value) > len("enc:v1:") && node.Value[:len("enc:v1:")] == "enc:v1:" {
		ciphertext, err := base64.StdEncoding.DecodeString(node.Value[len("enc:v1:"):])
		if err != nil {
			return errors.New("encrypted value in secrets.yml has invalid encoding")
		}
		plaintext, err := secretcrypt.Decrypt(current, ciphertext)
		if err != nil {
			return errors.New("encrypted value in secrets.yml cannot be decrypted with the active key")
		}
		defer clear(plaintext)
		reencrypted, err := secretcrypt.Encrypt(replacement, plaintext)
		if err != nil {
			return fmt.Errorf("reencrypt secrets.yml value: %w", err)
		}
		node.Value = "enc:v1:" + base64.StdEncoding.EncodeToString(reencrypted)
		return nil
	}
	for _, child := range node.Content {
		if err := reencryptYAMLSecrets(child, current, replacement); err != nil {
			return err
		}
	}
	return nil
}
