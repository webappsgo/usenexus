package runtime

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestSMTPFQDNAndCandidates(t *testing.T) {
	if got := smtpFQDN(" mail.example.net. "); got != "mail.example.net" {
		t.Fatalf("configured SMTP FQDN = %q", got)
	}
	candidates := smtpHostCandidates(context.Background(), "mx.example.net.")
	seen := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		if seen[candidate] {
			t.Fatalf("duplicate SMTP host candidate %q in %v", candidate, candidates)
		}
		seen[candidate] = true
	}
	for _, expected := range []string{"127.0.0.1", "172.17.0.1", "mx.example.net", "mail.mx.example.net", "smtp.mx.example.net"} {
		if !seen[expected] {
			t.Errorf("SMTP host candidates %v omit %q", candidates, expected)
		}
	}
	if host := smtpFQDN(""); strings.TrimSpace(host) == "" {
		t.Fatal("host-based SMTP FQDN is empty")
	}
}

func TestGatewayAndGlobalIPv4AreUsableWhenPresent(t *testing.T) {
	if gateway := defaultGateway(context.Background()); gateway != "" && (net.ParseIP(gateway) == nil || net.ParseIP(gateway).To4() == nil) {
		t.Fatalf("default gateway is not IPv4: %q", gateway)
	}
	if address := globalIPv4(); address != "" {
		parsed := net.ParseIP(address)
		if parsed == nil || parsed.To4() == nil || parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() {
			t.Fatalf("globalIPv4 returned non-public IPv4 address %q", address)
		}
	}
}
