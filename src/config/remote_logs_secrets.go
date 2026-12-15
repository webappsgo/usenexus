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
		return errors.New("loki credentials must be stored in secrets.yml under server.logs.remote.loki.auth")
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
	server := yamlMapChild(secrets.Content[0], "server")
	logs := yamlMapChild(server, "logs")
	remote := yamlMapChild(logs, "remote")
	loki := yamlMapChild(remote, "loki")
	secretAuth := yamlMapChild(loki, "auth")
	if secretAuth == nil {
		return nil
	}
	if value := yamlMapValue(secretAuth, "bearer_token"); value != "" {
		auth.BearerToken = value
	}
	if value := yamlMapValue(secretAuth, "username"); value != "" {
		auth.Username = value
	}
	if value := yamlMapValue(secretAuth, "password"); value != "" {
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
