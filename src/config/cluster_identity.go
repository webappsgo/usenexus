package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidateClusterIdentity(identity ClusterIdentityConfig, joined bool) error {
	if identity.ID != "" && !clusterNodeIDPattern.MatchString(identity.ID) {
		return errors.New("cluster node ID must be a 1–63 character lowercase slug")
	}
	if joined && identity.ID == "" {
		return errors.New("cluster node ID is required after joining")
	}
	if length := len([]rune(strings.TrimSpace(identity.DisplayName))); length < 1 || length > 80 {
		return errors.New("cluster display name must be 1–80 characters")
	}
	if strings.ContainsAny(identity.PublicURL, "\x00\r\n") {
		return errors.New("cluster public URL contains invalid characters")
	}
	return nil
}

func SaveClusterIdentity(configPath string, identity ClusterIdentityConfig, joined bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("server configuration path is unavailable")
	}
	if err := ValidateClusterIdentity(identity, joined); err != nil {
		return err
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse server configuration: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("server configuration must contain a mapping")
	}
	server := yamlMapNode(document.Content[0], "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return errors.New("server configuration is missing its server mapping")
	}
	cluster := ensureYAMLMapValue(server, "cluster")
	setYAMLScalar(cluster, "id", identity.ID, "!!str")
	setYAMLScalar(cluster, "display_name", strings.TrimSpace(identity.DisplayName), "!!str")
	setYAMLScalar(cluster, "public_url", strings.TrimSpace(identity.PublicURL), "!!str")
	if err := saveYAMLConfig(configPath, &document); err != nil {
		return fmt.Errorf("save cluster identity: %w", err)
	}
	return nil
}
