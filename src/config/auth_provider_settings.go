package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

// SaveAuthSessionSettings persists the configurable shared idle timeout and activity behavior.
func SaveAuthSessionSettings(configPath string, session SessionConfig) error {
	if _, err := time.ParseDuration(session.Admin.IdleTimeout); err != nil {
		return errors.New("admin session timeout must be a duration")
	}
	if _, err := time.ParseDuration(session.User.IdleTimeout); err != nil {
		return errors.New("user session timeout must be a duration")
	}
	if session.Admin.IdleTimeout != session.User.IdleTimeout {
		return errors.New("admin and user idle timeouts must match")
	}
	_, document, err := readAreaDocumentForSave(configPath, "auth.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	node := ensureYAMLMapValue(server, "session")
	setYAMLScalar(node, "extend_on_activity", fmt.Sprint(session.ExtendOnActivity), "!!bool")
	admin := ensureYAMLMapValue(node, "admin")
	user := ensureYAMLMapValue(node, "user")
	setYAMLScalar(admin, "idle_timeout", session.Admin.IdleTimeout, "!!str")
	setYAMLScalar(user, "idle_timeout", session.User.IdleTimeout, "!!str")
	return saveAreaDocument(configPath, "auth.yml", document)
}

// SaveExternalAuthSettings stores provider definitions separately from encrypted credentials.
func SaveExternalAuthSettings(configPath string, settings ExternalAuthConfig, security SecurityConfig) error {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if key, exists, err := currentEncryptionKey(configPath); err != nil {
		return err
	} else if exists {
		security.EncryptionKey = key
	}
	if err := ValidateExternalAuth(settings, security); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "auth.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	auth := ensureYAMLMapValue(server, "auth")
	encoded, err := yaml.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode external authentication settings: %w", err)
	}
	var authDocument yaml.Node
	if err := yaml.Unmarshal(encoded, &authDocument); err != nil {
		return fmt.Errorf("parse external authentication settings: %w", err)
	}
	if len(authDocument.Content) == 0 || authDocument.Content[0].Kind != yaml.MappingNode {
		return errors.New("external authentication settings must be a mapping")
	}
	for i := 0; i+1 < len(authDocument.Content[0].Content); i += 2 {
		key, value := authDocument.Content[0].Content[i], authDocument.Content[0].Content[i+1]
		setYAMLNode(auth, key.Value, value)
	}
	if err := saveExternalAuthSecrets(configPath, settings, security); err != nil {
		return err
	}
	return saveAreaDocument(configPath, "auth.yml", document)
}

func saveExternalAuthSecrets(configPath string, settings ExternalAuthConfig, security SecurityConfig) error {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	secretDoc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, secretDoc); err != nil {
			return fmt.Errorf("parse auth secrets: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read auth secrets: %w", err)
	}
	if len(secretDoc.Content) == 0 || secretDoc.Content[0].Kind != yaml.MappingNode {
		return errors.New("auth secrets must be a mapping")
	}
	key, err := base64.StdEncoding.DecodeString(security.EncryptionKey)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(security.EncryptionKey)
	}
	hasSecrets := false
	for _, p := range settings.OIDC.Providers {
		hasSecrets = hasSecrets || p.ClientSecret != ""
	}
	for _, p := range settings.LDAP.Providers {
		hasSecrets = hasSecrets || p.BindPassword != ""
	}
	for _, p := range settings.SAML.Providers {
		hasSecrets = hasSecrets || p.SPPrivateKeyPEM != ""
	}
	if hasSecrets && (err != nil || len(key) != 32) {
		return errors.New("server encryption key is unavailable for external authentication credentials")
	}
	secretAuth := canonicalSecretSection(secretDoc.Content[0], "auth")
	if secretAuth == nil {
		secretAuth = ensureYAMLMapValue(secretDoc.Content[0], "auth")
	}
	for _, family := range []struct{ name, key string }{{"oidc", "client_secret"}, {"ldap", "bind_password"}, {"saml", "sp_private_key_pem"}} {
		familyNode := ensureYAMLMapValue(secretAuth, family.name)
		providers := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		switch family.name {
		case "oidc":
			for _, p := range settings.OIDC.Providers {
				item, err := providerSecretNode(familyNode, p.Name, family.key, p.ClientSecret, key)
				if err != nil {
					return err
				}
				if item != nil {
					providers.Content = append(providers.Content, item)
				}
			}
		case "ldap":
			for _, p := range settings.LDAP.Providers {
				item, err := providerSecretNode(familyNode, p.Name, family.key, p.BindPassword, key)
				if err != nil {
					return err
				}
				if item != nil {
					providers.Content = append(providers.Content, item)
				}
			}
		case "saml":
			for _, p := range settings.SAML.Providers {
				item, err := providerSecretNode(familyNode, p.Name, family.key, p.SPPrivateKeyPEM, key)
				if err != nil {
					return err
				}
				if item != nil {
					providers.Content = append(providers.Content, item)
				}
			}
		}
		setYAMLNode(familyNode, "providers", providers)
	}
	if err := saveYAMLConfig(secretPath, secretDoc); err != nil {
		return fmt.Errorf("save external authentication credentials: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return fmt.Errorf("protect external authentication credentials: %w", err)
	}
	return nil
}

func providerSecretNode(familyNode *yaml.Node, name, keyName, value string, key []byte) (*yaml.Node, error) {
	if value != "" {
		return encryptedProviderSecret(name, keyName, value, key)
	}
	existing := yamlMapNode(familyNode, "providers")
	if existing == nil || existing.Kind != yaml.SequenceNode {
		return nil, nil
	}
	for _, provider := range existing.Content {
		if yamlMapValue(provider, "name") == name && yamlMapValue(provider, keyName) != "" {
			copy := *provider
			copy.Content = append([]*yaml.Node(nil), provider.Content...)
			return &copy, nil
		}
	}
	return nil, nil
}

func encryptedProviderSecret(name, keyName, value string, key []byte) (*yaml.Node, error) {
	ciphertext, err := secret.Encrypt(key, []byte(value))
	if err != nil {
		return nil, fmt.Errorf("encrypt external authentication credential: %w", err)
	}
	item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setYAMLScalar(item, "name", name, "!!str")
	setYAMLScalar(item, keyName, "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
	return item, nil
}

func loadExternalAuthSecrets(configPath string, auth *ExternalAuthConfig, security SecurityConfig, warnings *[]string) error {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read external authentication credentials: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse external authentication credentials: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(security.EncryptionKey)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(security.EncryptionKey)
	}
	root := doc.Content[0]
	authNode := canonicalSecretSection(root, "auth")
	load := func(family, keyName string, name string) string {
		familyNode := yamlMapNode(authNode, family)
		providers := yamlMapNode(familyNode, "providers")
		if providers == nil || providers.Kind != yaml.SequenceNode {
			return ""
		}
		for _, item := range providers.Content {
			if yamlMapValue(item, "name") != name {
				continue
			}
			value := yamlMapValue(item, keyName)
			if value == "" {
				return ""
			}
			if !strings.HasPrefix(value, "enc:v1:") {
				*warnings = append(*warnings, "legacy plaintext external authentication credential requires migration")
				return value
			}
			if err != nil || len(key) != 32 {
				*warnings = append(*warnings, "encrypted external authentication credential cannot be read because the encryption key is unavailable")
				return ""
			}
			ciphertext, decodeErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
			if decodeErr != nil {
				*warnings = append(*warnings, "encrypted external authentication credential has invalid encoding")
				return ""
			}
			plaintext, decryptErr := secret.Decrypt(key, ciphertext)
			if decryptErr != nil {
				*warnings = append(*warnings, "encrypted external authentication credential cannot be decrypted")
				return ""
			}
			return string(plaintext)
		}
		return ""
	}
	for i := range auth.OIDC.Providers {
		auth.OIDC.Providers[i].ClientSecret = load("oidc", "client_secret", auth.OIDC.Providers[i].Name)
	}
	for i := range auth.LDAP.Providers {
		auth.LDAP.Providers[i].BindPassword = load("ldap", "bind_password", auth.LDAP.Providers[i].Name)
	}
	for i := range auth.SAML.Providers {
		auth.SAML.Providers[i].SPPrivateKeyPEM = load("saml", "sp_private_key_pem", auth.SAML.Providers[i].Name)
	}
	return nil
}
