package config

import (
	"os"
	"strings"
)

func defaultI2PConfig() I2PConfig {
	return I2PConfig{
		Enabled: isApplicationContainer(), SAMAddress: "127.0.0.1:7656", VirtualPort: 80,
		InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5,
		SignatureType: 7, BootstrapTimeout: 300,
	}
}

func isApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	for _, path := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := strings.ToLower(string(data))
		for _, marker := range []string{"docker", "kubepods", "lxc"} {
			if strings.Contains(content, marker) {
				return true
			}
		}
	}
	return false
}
