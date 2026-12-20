package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

func loadContactSecrets(configPath string, contact *ContactPageConfig, roles *ContactConfig, security SecurityConfig, warnings *[]string) error {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	data, err := os.ReadFile(secretPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read contact secrets: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse contact secrets: %w", err)
	}
	if len(document.Content) == 0 {
		return nil
	}
	pages := yamlMapNode(yamlMapNode(yamlMapNode(document.Content[0], "server"), "pages"), "contact")
	value := strings.TrimSpace(yamlMapValue(pages, "captcha_secret_key"))
	key, err := base64.StdEncoding.DecodeString(security.EncryptionKey)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(security.EncryptionKey)
	}
	if err != nil || len(key) != 32 {
		if value != "" {
			*warnings = append(*warnings, "encrypted contact CAPTCHA secret cannot be read because the encryption key is unavailable")
		}
		return nil
	}
	loadRoleContactSecrets(document.Content[0], roles, key, warnings)
	if value != "" {
		if !strings.HasPrefix(value, "enc:v1:") {
			*warnings = append(*warnings, "plaintext contact CAPTCHA secret in secrets.yml must be migrated to encrypted storage")
			return nil
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil {
			*warnings = append(*warnings, "encrypted contact CAPTCHA secret has invalid encoding")
			return nil
		}
		plaintext, err := secretcrypt.Decrypt(key, ciphertext)
		if err != nil {
			*warnings = append(*warnings, "encrypted contact CAPTCHA secret cannot be decrypted")
			return nil
		}
		contact.CaptchaSecretKey = string(plaintext)
	}
	return nil
}

func loadRoleContactSecrets(root *yaml.Node, roles *ContactConfig, key []byte, warnings *[]string) {
	if roles == nil {
		return
	}
	roleSet := map[string]*ContactRoleConfig{"admin": &roles.Admin, "security": &roles.Security, "abuse": &roles.Abuse, "general": &roles.General}
	for role, config := range roleSet {
		webhooks := yamlMapNode(yamlMapNode(yamlMapNode(root, "server"), "contact"), role)
		webhooks = yamlMapNode(webhooks, "webhooks")
		for _, transport := range []string{"telegram", "discord", "slack", "generic"} {
			urlValue := yamlMapValue(webhooks, transport)
			secretValue := yamlMapValue(webhooks, transport+"_secret")
			url, urlErr := decryptContactValue(urlValue, key)
			secret, secretErr := decryptContactValue(secretValue, key)
			if urlErr != nil || secretErr != nil {
				*warnings = append(*warnings, "encrypted contact webhook value cannot be decrypted for server.contact."+role+".webhooks."+transport)
				continue
			}
			setContactWebhook(config, transport, string(url), true)
			setContactWebhook(config, transport, string(secret), false)
			if len(url) > 0 && len(secret) == 0 {
				*warnings = append(*warnings, "contact webhook signing secret is missing for server.contact."+role+".webhooks."+transport)
			}
		}
	}
}

func decryptContactValue(value string, key []byte) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	if !strings.HasPrefix(value, "enc:v1:") {
		return nil, errors.New("contact secret is not encrypted")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return nil, err
	}
	return secretcrypt.Decrypt(key, ciphertext)
}

func setContactWebhook(config *ContactRoleConfig, transport string, value string, endpoint bool) {
	if config == nil {
		return
	}
	if endpoint {
		switch transport {
		case "telegram":
			config.Webhooks.Telegram = value
		case "discord":
			config.Webhooks.Discord = value
		case "slack":
			config.Webhooks.Slack = value
		case "generic":
			config.Webhooks.Generic = value
		}
		return
	}
	switch transport {
	case "telegram":
		config.Webhooks.TelegramSecret = value
	case "discord":
		config.Webhooks.DiscordSecret = value
	case "slack":
		config.Webhooks.SlackSecret = value
	case "generic":
		config.Webhooks.GenericSecret = value
	}
}

// SaveContactCaptchaSecret encrypts and persists the configured CAPTCHA provider secret.
func SaveContactCaptchaSecret(configPath, value string, security SecurityConfig) error {
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if key, exists, err := currentEncryptionKey(configPath); err != nil {
		return err
	} else if exists {
		security.EncryptionKey = key
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	var document yaml.Node
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse contact secrets: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read contact secrets: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	key, err := base64.StdEncoding.DecodeString(security.EncryptionKey)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(security.EncryptionKey)
	}
	if value != "" && (err != nil || len(key) != 32) {
		return errors.New("server encryption key is unavailable for contact CAPTCHA secret")
	}
	contact := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "pages"), "contact")
	if value == "" {
		removeYAMLMapValue(contact, "captcha_secret_key")
	} else {
		ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
		if err != nil {
			return fmt.Errorf("encrypt contact CAPTCHA secret: %w", err)
		}
		setYAMLScalar(contact, "captcha_secret_key", "enc:v1:"+base64.StdEncoding.EncodeToString(ciphertext), "!!str")
	}
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return fmt.Errorf("save contact CAPTCHA secret: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return fmt.Errorf("protect contact CAPTCHA secret: %w", err)
	}
	return nil
}

// SaveContactWebhook stores a role webhook URL and its per-endpoint signing secret encrypted in secrets.yml.
func SaveContactWebhook(configPath, role, transport, endpoint string, security SecurityConfig) error {
	role = strings.TrimSpace(role)
	transport = strings.TrimSpace(transport)
	endpoint = strings.TrimSpace(endpoint)
	if role != "admin" && role != "security" && role != "abuse" && role != "general" {
		return errors.New("invalid contact webhook role")
	}
	if transport != "telegram" && transport != "discord" && transport != "slack" && transport != "generic" {
		return errors.New("invalid contact webhook transport")
	}
	if endpoint != "" {
		if !strings.HasPrefix(endpoint, "https://") {
			return errors.New("contact webhook URL must use HTTPS")
		}
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if key, exists, err := currentEncryptionKey(configPath); err != nil {
		return err
	} else if exists {
		security.EncryptionKey = key
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	var document yaml.Node
	if data, err := os.ReadFile(secretPath); err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse contact secrets: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read contact secrets: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	key, err := base64.StdEncoding.DecodeString(security.EncryptionKey)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(security.EncryptionKey)
	}
	if endpoint != "" && (err != nil || len(key) != 32) {
		return errors.New("server encryption key is unavailable for contact webhook")
	}
	root := document.Content[0]
	webhooks := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(root, "server"), "contact"), role), "webhooks")
	urlKey, secretKey := transport, transport+"_secret"
	if endpoint == "" {
		removeYAMLMapValue(webhooks, urlKey)
		removeYAMLMapValue(webhooks, secretKey)
	} else {
		secretText := yamlMapValue(webhooks, secretKey)
		secret, decryptErr := decryptContactValue(secretText, key)
		if decryptErr != nil {
			secret = nil
		}
		if len(secret) == 0 {
			secret = make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return fmt.Errorf("generate webhook signing secret: %w", err)
			}
		}
		urlCipher, err := secretcrypt.Encrypt(key, []byte(endpoint))
		if err != nil {
			return fmt.Errorf("encrypt contact webhook URL: %w", err)
		}
		secretCipher, err := secretcrypt.Encrypt(key, secret)
		if err != nil {
			return fmt.Errorf("encrypt contact webhook signing secret: %w", err)
		}
		setYAMLScalar(webhooks, urlKey, "enc:v1:"+base64.StdEncoding.EncodeToString(urlCipher), "!!str")
		setYAMLScalar(webhooks, secretKey, "enc:v1:"+base64.StdEncoding.EncodeToString(secretCipher), "!!str")
		clear(secret)
	}
	if err := saveYAMLConfig(secretPath, &document); err != nil {
		return fmt.Errorf("save contact webhook secret: %w", err)
	}
	if err := os.Chmod(secretPath, 0600); err != nil {
		return fmt.Errorf("protect contact webhook secret: %w", err)
	}
	return nil
}
