package server

import (
	"os"
	"testing"
)

func TestNewDNSChallengeProviderValidatesAndRestoresEnvironment(t *testing.T) {
	const credential = "CF_DNS_API_TOKEN"
	t.Setenv(credential, "host-provided-token")
	provider, err := newDNSChallengeProvider("cloudflare", map[string]string{credential: "request-token"})
	if err != nil {
		t.Fatalf("construct Cloudflare provider: %v", err)
	}
	if provider == nil {
		t.Fatal("provider constructor returned nil")
	}
	if actual, ok := os.LookupEnv(credential); !ok || actual != "host-provided-token" {
		t.Fatal("provider environment was not restored after construction")
	}
	_, err = newDNSChallengeProvider("not-a-lego-provider", nil)
	if err == nil {
		t.Fatal("unknown provider was accepted")
	}
}
