package config

import (
	"fmt"
	"strconv"
	"strings"
)

type TorValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidateTorSettings applies the field bounds used by the administrator Tor page.
func ValidateTorSettings(settings TorConfig) []TorValidationError {
	var failures []TorValidationError
	add := func(field, message string) {
		failures = append(failures, TorValidationError{Field: field, Message: message})
	}
	if settings.MaxCircuits < 1 || settings.MaxCircuits > 128 {
		add("max_circuits", "Must be between 1 and 128")
	}
	if settings.CircuitTimeout < 10 || settings.CircuitTimeout > 300 {
		add("circuit_timeout", "Must be between 10 and 300 seconds")
	}
	if settings.BootstrapTimeout < 30 || settings.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "Must be between 30 and 600 seconds")
	}
	if settings.MaxStreamsPerCircuit < 10 || settings.MaxStreamsPerCircuit > 500 {
		add("max_streams_per_circuit", "Must be between 10 and 500")
	}
	rate, rateErr := parseTorBandwidth(settings.BandwidthRate)
	if rateErr != nil {
		add("bandwidth_rate", "Format: number + KB or MB (e.g. 1 MB)")
	}
	burst, burstErr := parseTorBandwidth(settings.BandwidthBurst)
	if burstErr != nil {
		add("bandwidth_burst", "Format: number + KB or MB (e.g. 2 MB)")
	} else if rateErr == nil && burst < rate {
		add("bandwidth_burst", "Must be greater than or equal to bandwidth_rate")
	}
	if settings.MaxMonthlyBandwidth != "unlimited" && !torMonthlyPattern.MatchString(strings.TrimSpace(settings.MaxMonthlyBandwidth)) {
		add("max_monthly_bandwidth", "Format: number + GB/TB or unlimited")
	}
	if settings.NumIntroPoints < 3 || settings.NumIntroPoints > 10 {
		add("num_intro_points", "Must be between 3 and 10")
	}
	if settings.VirtualPort < 1 || settings.VirtualPort > 65535 {
		add("virtual_port", "Must be between 1 and 65535")
	}
	return failures
}

// SaveTorSettings persists only settings exposed by the administrator Tor panel.
func SaveTorSettings(configPath string, settings TorConfig) error {
	if failures := ValidateTorSettings(settings); len(failures) > 0 {
		return fmt.Errorf("invalid Tor setting %s: %s", failures[0].Field, failures[0].Message)
	}
	_, document, err := readAreaDocumentForSave(configPath, "tor.yml")
	if err != nil {
		return err
	}
	normalizeLegacyOverlaySections(document)
	tor := ensureYAMLMapValue(document.Content[0], "tor")
	setYAMLScalar(tor, "use_network", strconv.FormatBool(settings.UseNetwork), "!!bool")
	setYAMLScalar(tor, "allow_user_preference", strconv.FormatBool(settings.AllowUserPreference), "!!bool")
	setYAMLScalar(tor, "max_circuits", strconv.Itoa(settings.MaxCircuits), "!!int")
	setYAMLScalar(tor, "circuit_timeout", strconv.Itoa(settings.CircuitTimeout), "!!int")
	setYAMLScalar(tor, "bootstrap_timeout", strconv.Itoa(settings.BootstrapTimeout), "!!int")
	setYAMLScalar(tor, "safe_logging", strconv.FormatBool(settings.SafeLogging), "!!bool")
	setYAMLScalar(tor, "max_streams_per_circuit", strconv.Itoa(settings.MaxStreamsPerCircuit), "!!int")
	setYAMLScalar(tor, "close_circuit_on_stream_limit", strconv.FormatBool(settings.CloseCircuitOnStreamLimit), "!!bool")
	setYAMLScalar(tor, "bandwidth_rate", settings.BandwidthRate, "!!str")
	setYAMLScalar(tor, "bandwidth_burst", settings.BandwidthBurst, "!!str")
	setYAMLScalar(tor, "max_monthly_bandwidth", settings.MaxMonthlyBandwidth, "!!str")
	setYAMLScalar(tor, "num_intro_points", strconv.Itoa(settings.NumIntroPoints), "!!int")
	setYAMLScalar(tor, "virtual_port", strconv.Itoa(settings.VirtualPort), "!!int")
	return saveAreaDocument(configPath, "tor.yml", document)
}
