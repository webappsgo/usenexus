package config

import (
	"errors"
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

func SaveSMTPListenerSettings(configPath string, mx SMTPInConfig, submission SMTPSubmissionConfig, smtps SMTPSConfig) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	if err := ValidateSMTPListenerSettings(mx, submission, smtps); err != nil {
		return err
	}
	current, err := Load(configPath)
	if err != nil {
		return fmt.Errorf("load current SMTP listener settings: %w", err)
	}
	current.SMTPIn = mx
	current.SMTPSubmission = submission
	current.SMTPS = smtps
	if err := current.Validate(); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "smtp.yml")
	if err != nil {
		return err
	}
	root := document.Content[0]
	smtp := ensureYAMLMapValue(root, "smtp")
	writeSMTPMX(ensureYAMLMapValue(smtp, "mx"), mx)
	writeSMTPSubmission(ensureYAMLMapValue(smtp, "submission"), submission)
	writeSMTPS(ensureYAMLMapValue(smtp, "smtps"), smtps)
	return saveAreaDocument(configPath, "smtp.yml", document)
}

func ValidateSMTPListenerSettings(mx SMTPInConfig, submission SMTPSubmissionConfig, smtps SMTPSConfig) error {
	current := Default()
	current.SMTPIn = mx
	current.SMTPSubmission = submission
	current.SMTPS = smtps
	return current.Validate()
}

func writeSMTPMX(node *yaml.Node, settings SMTPInConfig) {
	setYAMLScalar(node, "enabled", strconv.FormatBool(settings.Enabled), "!!bool")
	setYAMLScalar(node, "address", settings.Address, "!!str")
	setYAMLScalar(node, "port", strconv.Itoa(settings.Port), "!!int")
	setYAMLScalar(node, "mode", settings.Mode, "!!str")
	setYAMLSequence(node, "trusted_networks", settings.TrustedNetworks)
	setYAMLScalar(node, "require_starttls", strconv.FormatBool(settings.RequireSTARTTLS), "!!bool")
	setYAMLScalar(node, "auth_enabled", strconv.FormatBool(settings.AuthEnabled), "!!bool")
	setYAMLScalar(node, "require_auth", strconv.FormatBool(settings.RequireAuth), "!!bool")
	setYAMLScalar(node, "max_message_size", strconv.FormatInt(settings.MaxMessageSize, 10), "!!int")
	setYAMLScalar(node, "max_recipients", strconv.Itoa(settings.MaxRecipients), "!!int")
	setYAMLScalar(node, "max_connections", strconv.Itoa(settings.MaxConnections), "!!int")
}

func writeSMTPSubmission(node *yaml.Node, settings SMTPSubmissionConfig) {
	setYAMLScalar(node, "enabled", strconv.FormatBool(settings.Enabled), "!!bool")
	setYAMLScalar(node, "address", settings.Address, "!!str")
	setYAMLScalar(node, "port", strconv.Itoa(settings.Port), "!!int")
}

func writeSMTPS(node *yaml.Node, settings SMTPSConfig) {
	setYAMLScalar(node, "enabled", strconv.FormatBool(settings.Enabled), "!!bool")
	setYAMLScalar(node, "address", settings.Address, "!!str")
	setYAMLScalar(node, "port", strconv.Itoa(settings.Port), "!!int")
}
