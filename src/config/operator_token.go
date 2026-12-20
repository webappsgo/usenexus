package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// RotateOperatorToken replaces the persisted operator token without exposing it in configuration output.
func RotateOperatorToken(configPath string) (string, error) {
	if filepath.Base(configPath) != "server.yml" {
		return "", errors.New("operator token rotation requires the server.yml path")
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return "", fmt.Errorf("secure secrets.yml: %w", err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read secrets.yml: %w", err)
	}
	document := yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return "", fmt.Errorf("parse secrets.yml: %w", err)
		}
		if err := rejectDuplicateYAMLKeys(&document); err != nil {
			return "", fmt.Errorf("parse secrets.yml: %w", err)
		}
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return "", errors.New("secrets.yml must contain a mapping")
	}
	token, err := newToken("adm_")
	if err != nil {
		return "", fmt.Errorf("generate operator token: %w", err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	setYAMLScalar(server, "token", token, "!!str")
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return "", fmt.Errorf("write secrets.yml: %w", err)
	}
	return token, nil
}
