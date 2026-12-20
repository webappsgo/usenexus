package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

// SaveBackupPassword stores the scheduled-backup password encrypted at rest.
// An empty password removes it; compliance enforcement belongs to the caller.
func SaveBackupPassword(configPath, password string) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	if _, err := Load(configPath); err != nil {
		return fmt.Errorf("load backup encryption settings: %w", err)
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse secrets.yml: %w", err)
	}
	if len(document.Content) == 0 {
		return errors.New("secrets.yml is empty")
	}
	security := canonicalSecretSection(document.Content[0], "security")
	keyText := yamlMapValue(security, "encryption_key")
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil && keyText != "" {
		key, err = base64.RawStdEncoding.DecodeString(keyText)
	}
	if err != nil || len(key) != 32 {
		return errors.New("security.encryption_key is unavailable or invalid")
	}
	backup := canonicalSecretSection(document.Content[0], "backup")
	if backup == nil {
		backup = ensureYAMLMapValue(document.Content[0], "backup")
	}
	if password == "" {
		removeYAMLMapValue(backup, "encryption_password")
	} else {
		ciphertext, err := secret.Encrypt(key, []byte(password))
		if err != nil {
			return fmt.Errorf("encrypt backup password at rest: %w", err)
		}
		setYAMLScalar(backup, "encryption_password", "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
	}
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return fmt.Errorf("save encrypted backup password: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return fmt.Errorf("protect secrets.yml: %w", err)
	}
	return nil
}

// SaveServerOperatorToken persists the token that identifies this server to
// local operators, preserving it across restore operations.
func SaveServerOperatorToken(configPath, token string) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	if !validPrefixedToken(token, "adm_") {
		return errors.New("server operator token is invalid")
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	var document yaml.Node
	data, err := os.ReadFile(secretPath)
	if err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse secrets.yml: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read secrets.yml: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	setYAMLScalar(server, "token", token, "!!str")
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return fmt.Errorf("save server operator token: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return fmt.Errorf("protect secrets.yml: %w", err)
	}
	return nil
}

// SaveBackupSettings writes validated retention and restore settings to maintenance.yml.
func SaveBackupSettings(configPath string, retention BackupRetentionConfig, restore RestoreConfig) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	defaults := Default()
	if err := validateBackupRestore(BackupConfig{Retention: retention}, restore, defaults.Server.Maintenance); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "maintenance.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	backup := ensureYAMLMapValue(server, "backup")
	retentionNode := ensureYAMLMapValue(backup, "retention")
	setYAMLScalar(retentionNode, "max_backups", strconv.Itoa(retention.MaxBackups), "!!int")
	setYAMLScalar(retentionNode, "keep_weekly", strconv.Itoa(retention.KeepWeekly), "!!int")
	setYAMLScalar(retentionNode, "keep_monthly", strconv.Itoa(retention.KeepMonthly), "!!int")
	setYAMLScalar(retentionNode, "keep_yearly", strconv.Itoa(retention.KeepYearly), "!!int")
	setYAMLScalar(retentionNode, "max_total_size", retention.MaxTotalSize, "!!str")
	restoreNode := ensureYAMLMapValue(server, "restore")
	setYAMLScalar(restoreNode, "max_archive_size", restore.MaxArchiveSize, "!!str")
	setYAMLScalar(restoreNode, "max_expanded_size", restore.MaxExpandedSize, "!!str")
	setYAMLScalar(restoreNode, "max_files", strconv.Itoa(restore.MaxFiles), "!!int")
	setYAMLScalar(restoreNode, "max_path_length", strconv.Itoa(restore.MaxPathLength), "!!int")
	setYAMLScalar(restoreNode, "max_file_size", restore.MaxFileSize, "!!str")
	setYAMLScalar(restoreNode, "max_ratio", strconv.Itoa(restore.MaxRatio), "!!int")
	return saveAreaDocument(configPath, "maintenance.yml", document)
}

// SaveImportSettings writes validated import bounds to maintenance.yml.
func SaveImportSettings(configPath string, settings ImportConfig) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	if err := validateImport(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "maintenance.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	importSettings := ensureYAMLMapValue(server, "import")
	setYAMLScalar(importSettings, "max_archive_size", settings.MaxArchiveSize, "!!str")
	setYAMLScalar(importSettings, "max_expanded_size", settings.MaxExpandedSize, "!!str")
	setYAMLScalar(importSettings, "max_files", strconv.Itoa(settings.MaxFiles), "!!int")
	setYAMLScalar(importSettings, "max_file_size", settings.MaxFileSize, "!!str")
	setYAMLScalar(importSettings, "max_ratio", strconv.Itoa(settings.MaxRatio), "!!int")
	return saveAreaDocument(configPath, "maintenance.yml", document)
}
