package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

func TestNormalizeDKIMDomain(t *testing.T) {
	got, err := normalizeDKIMDomain(" Example.COM. ")
	if err != nil || got != "example.com" {
		t.Fatalf("normalize domain = %q, %v", got, err)
	}
	for _, input := range []string{"", "bad..example", "-bad.example", "example_.com", "a.."} {
		if _, err := normalizeDKIMDomain(input); err == nil {
			t.Errorf("normalizeDKIMDomain(%q) unexpectedly succeeded", input)
		}
	}
}

func TestValidDKIMSelector(t *testing.T) {
	for _, selector := range []string{"s1", "mail-key_2"} {
		if !validDKIMSelector(selector) {
			t.Errorf("selector %q rejected", selector)
		}
	}
	for _, selector := range []string{"", strings.Repeat("a", 64), "bad.selector", "bad selector"} {
		if validDKIMSelector(selector) {
			t.Errorf("selector %q accepted", selector)
		}
	}
}

func TestDKIMPublicDNSBytes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := dkimPublicDNSBytes(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	parsedRSA, err := x509.ParsePKCS1PublicKey(rsaDER)
	if err != nil || parsedRSA.N.Cmp(rsaKey.N) != 0 {
		t.Fatalf("RSA DNS key did not round trip: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := dkimPublicDNSBytes(edKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if string(edDER) != string(edKey.Public().(ed25519.PublicKey)) {
		t.Fatal("Ed25519 DNS key bytes differ")
	}
	public := base64.StdEncoding.EncodeToString(rsaDER)
	if got := dkimDNSRecord("s1", "example.com", "rsa", public); !strings.Contains(got, "s1._domainkey.example.com TXT (") || strings.Count(got, "\"") < 4 {
		t.Fatalf("unexpected DNS record %q", got)
	}
}
