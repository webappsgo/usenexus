package runtime

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

func smtpHostCandidates(ctx context.Context, configuredFQDN string) []string {
	candidates := make([]string, 0, 7)
	seen := make(map[string]struct{}, 7)
	add := func(host string) {
		host = strings.TrimSuffix(strings.TrimSpace(host), ".")
		if host == "" {
			return
		}
		if _, exists := seen[host]; exists {
			return
		}
		seen[host] = struct{}{}
		candidates = append(candidates, host)
	}
	add("127.0.0.1")
	add("172.17.0.1")
	if gateway := defaultGateway(ctx); gateway != "" {
		add(gateway)
	}
	fqdn := smtpFQDN(configuredFQDN)
	add(fqdn)
	add(globalIPv4())
	if fqdn != "" {
		add("mail." + strings.TrimSuffix(fqdn, "."))
		add("smtp." + strings.TrimSuffix(fqdn, "."))
	}
	return candidates
}

func smtpFQDN(configured string) string {
	if configured != "" {
		return strings.TrimSuffix(strings.TrimSpace(configured), ".")
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	if canonical, err := net.LookupCNAME(hostname); err == nil {
		return strings.TrimSuffix(strings.TrimSpace(canonical), ".")
	}
	return hostname
}

func defaultGateway(ctx context.Context) string {
	if runtime.GOOS == "linux" {
		contents, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return ""
		}
		lines := strings.Split(string(contents), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[1] != "00000000" {
				continue
			}
			flags, err := strconv.ParseUint(fields[3], 16, 16)
			if err != nil || flags&2 == 0 {
				continue
			}
			gateway, err := strconv.ParseUint(fields[2], 16, 32)
			if err == nil {
				return net.IPv4(byte(gateway), byte(gateway>>8), byte(gateway>>16), byte(gateway>>24)).String()
			}
		}
		return ""
	}
	commandCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	var command *exec.Cmd
	if runtime.GOOS == "windows" {
		command = exec.CommandContext(commandCtx, "route", "PRINT", "-4")
	} else {
		command = exec.CommandContext(commandCtx, "route", "-n", "get", "default")
	}
	output, err := command.Output()
	if err != nil {
		return ""
	}
	if runtime.GOOS == "windows" {
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
				if address := net.ParseIP(fields[2]); address != nil && address.To4() != nil {
					return address.String()
				}
			}
		}
		return ""
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 2)
		if len(fields) == 2 && strings.TrimSpace(fields[0]) == "gateway" {
			if address := net.ParseIP(strings.TrimSpace(fields[1])); address != nil && address.To4() != nil {
				return address.String()
			}
		}
	}
	return ""
}

func globalIPv4() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	addresses := make([]string, 0)
	for _, networkInterface := range interfaces {
		values, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, value := range values {
			prefix, err := netip.ParsePrefix(value.String())
			if err != nil {
				continue
			}
			address := prefix.Addr()
			carrierGradeNAT := false
			if address.Is4() {
				bytes := address.As4()
				carrierGradeNAT = bytes[0] == 100 && bytes[1]&0xc0 == 64
			}
			if address.Is4() && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsUnspecified() && !carrierGradeNAT {
				addresses = append(addresses, address.String())
			}
		}
	}
	if len(addresses) == 0 {
		return ""
	}
	sort.Strings(addresses)
	return addresses[0]
}
