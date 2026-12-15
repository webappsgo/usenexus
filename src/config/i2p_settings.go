package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type I2PValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidateI2PSettings applies the field bounds used by the administrator I2P page.
func ValidateI2PSettings(settings I2PConfig) []I2PValidationError {
	var failures []I2PValidationError
	add := func(field, message string) {
		failures = append(failures, I2PValidationError{Field: field, Message: message})
	}
	if settings.VirtualPort < 1 || settings.VirtualPort > 65535 {
		add("virtual_port", "Must be a valid port (1-65535)")
	}
	for _, field := range []struct {
		name  string
		value int
	}{{"inbound_length", settings.InboundLength}, {"outbound_length", settings.OutboundLength}} {
		if field.value < 0 || field.value > 7 {
			add(field.name, "Must be between 0 and 7")
		}
	}
	for _, field := range []struct {
		name  string
		value int
	}{{"inbound_quantity", settings.InboundQuantity}, {"outbound_quantity", settings.OutboundQuantity}} {
		if field.value < 1 || field.value > 16 {
			add(field.name, "Must be between 1 and 16")
		}
	}
	if settings.SignatureType != 0 && settings.SignatureType != 7 {
		add("signature_type", "Must be 0 (DSA-SHA1) or 7 (EdDSA-Ed25519)")
	}
	if settings.BootstrapTimeout < 30 || settings.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "Must be between 30 and 600 seconds")
	}
	if strings.ContainsAny(settings.Binary, "\x00\r\n") {
		add("binary", "Enter a valid executable path or leave blank for automatic detection")
	}
	if strings.TrimSpace(settings.SAMAddress) == "" || strings.ContainsAny(settings.SAMAddress, "\r\n") {
		add("sam_address", "Enter a valid host:port address")
	} else if _, port, err := net.SplitHostPort(settings.SAMAddress); err != nil {
		add("sam_address", "Enter a valid host:port address")
	} else if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		add("sam_address", "Port must be between 1 and 65535")
	}
	return failures
}

// SaveI2PEnabled persists the administrator's I2P activation choice in server.yml.
func SaveI2PEnabled(configPath string, enabled bool) error {
	settings := Default().Server.I2P
	settings.Enabled = enabled
	_, document, err := readAreaDocumentForSave(configPath, "i2p.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	i2p := ensureYAMLMapValue(server, "i2p")
	decode := func(name string, destination any) error {
		if value := yamlMapNode(i2p, name); value != nil {
			if err := value.Decode(destination); err != nil {
				return fmt.Errorf("decode server.i2p.%s: %w", name, err)
			}
		}
		return nil
	}
	for _, field := range []struct {
		name        string
		destination any
	}{{"binary", &settings.Binary}, {"sam_address", &settings.SAMAddress}, {"virtual_port", &settings.VirtualPort}, {"inbound_length", &settings.InboundLength}, {"outbound_length", &settings.OutboundLength}, {"inbound_quantity", &settings.InboundQuantity}, {"outbound_quantity", &settings.OutboundQuantity}, {"signature_type", &settings.SignatureType}, {"bootstrap_timeout", &settings.BootstrapTimeout}} {
		if err := decode(field.name, field.destination); err != nil {
			return err
		}
	}
	return SaveI2PSettings(configPath, settings)
}

// SaveI2PSettings persists the administrator's I2P configuration in server.yml.
func SaveI2PSettings(configPath string, settings I2PConfig) error {
	if failures := ValidateI2PSettings(settings); len(failures) > 0 {
		return fmt.Errorf("invalid I2P setting %s: %s", failures[0].Field, failures[0].Message)
	}
	_, document, err := readAreaDocumentForSave(configPath, "i2p.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	i2p := ensureYAMLMapValue(server, "i2p")
	setYAMLScalar(i2p, "enabled", strconv.FormatBool(settings.Enabled), "!!bool")
	setYAMLScalar(i2p, "binary", settings.Binary, "!!str")
	setYAMLScalar(i2p, "sam_address", settings.SAMAddress, "!!str")
	setYAMLScalar(i2p, "virtual_port", strconv.Itoa(settings.VirtualPort), "!!int")
	setYAMLScalar(i2p, "inbound_length", strconv.Itoa(settings.InboundLength), "!!int")
	setYAMLScalar(i2p, "outbound_length", strconv.Itoa(settings.OutboundLength), "!!int")
	setYAMLScalar(i2p, "inbound_quantity", strconv.Itoa(settings.InboundQuantity), "!!int")
	setYAMLScalar(i2p, "outbound_quantity", strconv.Itoa(settings.OutboundQuantity), "!!int")
	setYAMLScalar(i2p, "signature_type", strconv.Itoa(settings.SignatureType), "!!int")
	setYAMLScalar(i2p, "bootstrap_timeout", strconv.Itoa(settings.BootstrapTimeout), "!!int")
	return saveAreaDocument(configPath, "i2p.yml", document)
}
