package config

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	torBandwidthPattern = regexp.MustCompile(`^(\d+)\s*(KB|MB)$`)
	torMonthlyPattern   = regexp.MustCompile(`^(\d+)\s*(GB|TB)$`)
)

func validateOverlays(tor TorConfig, i2p I2PConfig) error {
	if tor.MaxCircuits < 1 || tor.MaxCircuits > 128 {
		return errors.New("server.tor.max_circuits must be between 1 and 128")
	}
	if tor.StartupTimeout < 10 || tor.StartupTimeout > 300 {
		return errors.New("server.tor.startup_timeout must be between 10 and 300 seconds")
	}
	if tor.CircuitTimeout < 10 || tor.CircuitTimeout > 300 {
		return errors.New("server.tor.circuit_timeout must be between 10 and 300 seconds")
	}
	if tor.BootstrapTimeout < 30 || tor.BootstrapTimeout > 600 {
		return errors.New("server.tor.bootstrap_timeout must be between 30 and 600 seconds")
	}
	if tor.MaxStreamsPerCircuit < 10 || tor.MaxStreamsPerCircuit > 500 {
		return errors.New("server.tor.max_streams_per_circuit must be between 10 and 500")
	}
	if tor.NumIntroPoints < 3 || tor.NumIntroPoints > 10 {
		return errors.New("server.tor.num_intro_points must be between 3 and 10")
	}
	if tor.VirtualPort < 1 || tor.VirtualPort > 65535 {
		return errors.New("server.tor.virtual_port must be between 1 and 65535")
	}
	rate, err := parseTorBandwidth(tor.BandwidthRate)
	if err != nil {
		return errors.New("server.tor.bandwidth_rate must use a number followed by KB or MB")
	}
	burst, err := parseTorBandwidth(tor.BandwidthBurst)
	if err != nil {
		return errors.New("server.tor.bandwidth_burst must use a number followed by KB or MB")
	}
	if burst < rate {
		return errors.New("server.tor.bandwidth_burst must be greater than or equal to bandwidth_rate")
	}
	monthly := strings.TrimSpace(tor.MaxMonthlyBandwidth)
	if monthly != "unlimited" {
		if !torMonthlyPattern.MatchString(monthly) {
			return errors.New("server.tor.max_monthly_bandwidth must use a number followed by GB or TB, or unlimited")
		}
	}
	if i2p.SAMAddress == "" {
		return errors.New("server.i2p.sam_address is required")
	}
	if _, _, err := net.SplitHostPort(i2p.SAMAddress); err != nil {
		return fmt.Errorf("server.i2p.sam_address must be host:port: %w", err)
	}
	if i2p.VirtualPort < 1 || i2p.VirtualPort > 65535 {
		return errors.New("server.i2p.virtual_port must be between 1 and 65535")
	}
	if i2p.InboundLength < 0 || i2p.InboundLength > 7 || i2p.OutboundLength < 0 || i2p.OutboundLength > 7 {
		return errors.New("server.i2p tunnel lengths must be between 0 and 7")
	}
	if i2p.InboundQuantity < 1 || i2p.InboundQuantity > 16 || i2p.OutboundQuantity < 1 || i2p.OutboundQuantity > 16 {
		return errors.New("server.i2p tunnel quantities must be between 1 and 16")
	}
	if i2p.SignatureType != 7 {
		return errors.New("server.i2p.signature_type must be 7")
	}
	if i2p.BootstrapTimeout < 30 || i2p.BootstrapTimeout > 600 {
		return errors.New("server.i2p.bootstrap_timeout must be between 30 and 600 seconds")
	}
	if strings.ContainsAny(tor.Binary+i2p.Binary, "\r\n") {
		return errors.New("overlay binary paths cannot contain line breaks")
	}
	return nil
}

func parseTorBandwidth(value string) (uint64, error) {
	match := torBandwidthPattern.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return 0, errors.New("invalid Tor bandwidth value")
	}
	amount, err := strconv.ParseUint(match[1], 10, 64)
	if err != nil {
		return 0, err
	}
	multiplier := uint64(1024)
	if match[2] == "MB" {
		multiplier *= 1024
	}
	if amount > ^uint64(0)/multiplier {
		return 0, errors.New("tor bandwidth value is too large")
	}
	return amount * multiplier, nil
}
