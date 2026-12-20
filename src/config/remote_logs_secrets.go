package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

func loadRemoteLogSecrets(configPath string, settings *RemoteLogsConfig) error {
	auth := &settings.Loki.Auth
	if auth.BearerToken != "" || auth.Username != "" || auth.Password != "" {
		return errors.New("loki credentials must be stored in secrets.yml under metrics.loki")
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	data, err := os.ReadFile(secretPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read remote log secrets: %w", err)
	}
	if len(data) == 0 {
		return nil
	}
	var secrets yaml.Node
	if err := yaml.Unmarshal(data, &secrets); err != nil {
		return fmt.Errorf("parse remote log secrets: %w", err)
	}
	if len(secrets.Content) == 0 {
		return nil
	}
	root := secrets.Content[0]
	metrics := yamlMapChild(root, "metrics")
	loki := yamlMapChild(metrics, "loki")
	token := yamlMapChild(loki, "token")
	secretAuth := yamlMapChild(yamlMapChild(yamlMapChild(yamlMapChild(root, "server"), "logs"), "remote"), "loki")
	secretAuth = yamlMapChild(secretAuth, "auth")
	bearerToken := yamlMapValue(token, "push")
	if bearerToken == "" {
		bearerToken = yamlMapValue(secretAuth, "bearer_token")
	}
	if value := bearerToken; value != "" {
		auth.BearerToken = value
	}
	username := yamlMapValue(loki, "username")
	if username == "" {
		username = yamlMapValue(secretAuth, "username")
	}
	if value := username; value != "" {
		auth.Username = value
	}
	password := yamlMapValue(loki, "password")
	if password == "" {
		password = yamlMapValue(secretAuth, "password")
	}
	if value := password; value != "" {
		auth.Password = value
	}
	return nil
}

func yamlMapChild(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key && node.Content[index+1].Kind == yaml.MappingNode {
			return node.Content[index+1]
		}
	}
	return nil
}
