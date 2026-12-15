package nntp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ResolveCertificate finds the configured certificate or follows the AI.md lookup order.
func ResolveCertificate(configDir, certPath, keyPath, fqdn string) (string, string, error) {
	if certPath != "" {
		return resolveCertPath(configDir, certPath), resolveCertPath(configDir, keyPath), nil
	}
	if fqdn == "" {
		return "", "", errors.New("server FQDN is required for automatic certificate lookup")
	}
	candidates := [][2]string{
		{"/etc/letsencrypt/live/domain/fullchain.pem", "/etc/letsencrypt/live/domain/privkey.pem"},
		{filepath.Join("/etc/letsencrypt/live", fqdn, "fullchain.pem"), filepath.Join("/etc/letsencrypt/live", fqdn, "privkey.pem")},
		{filepath.Join(configDir, "ssl", "letsencrypt", fqdn, "fullchain.pem"), filepath.Join(configDir, "ssl", "letsencrypt", fqdn, "privkey.pem")},
		{filepath.Join(configDir, "ssl", "local", fqdn, "cert.pem"), filepath.Join(configDir, "ssl", "local", fqdn, "key.pem")},
	}
	for _, candidate := range candidates {
		if regularFile(candidate[0]) && regularFile(candidate[1]) {
			return candidate[0], candidate[1], nil
		}
	}
	return "", "", fmt.Errorf("no certificate and key were found for %q", fqdn)
}

func resolveCertPath(configDir, name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	clean := filepath.Clean(name)
	if clean == "ssl" || strings.HasPrefix(clean, "ssl"+string(filepath.Separator)) {
		return filepath.Join(configDir, clean)
	}
	return filepath.Join(configDir, "ssl", clean)
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// ValidateCertificate checks the key pair, hostname, and validity before binding NNTPS.
func ValidateCertificate(certPath, keyPath, fqdn string) error {
	_, err := loadCertificate(certPath, keyPath, fqdn)
	return err
}

func loadCertificate(certPath, keyPath, fqdn string) (*tls.Certificate, error) {
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load NNTP TLS certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse NNTP TLS certificate: %w", err)
	}
	if fqdn != "" {
		if err := leaf.VerifyHostname(fqdn); err != nil {
			return nil, fmt.Errorf("NNTP TLS certificate does not match server FQDN: %w", err)
		}
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("NNTP TLS certificate is outside its validity period")
	}
	certificate.Leaf = leaf
	return &certificate, nil
}

// NewTLSConfig reloads and validates the configured certificate on each handshake.
func NewTLSConfig(certPath, keyPath, fqdn, minimum string) *tls.Config {
	minVersion := uint16(tls.VersionTLS12)
	if minimum == "TLS1.3" {
		minVersion = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion:     minVersion,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return loadCertificate(certPath, keyPath, fqdn) },
	}
}

// TLSListener wraps an NNTP socket for implicit TLS on the NNTPS port.
func TLSListener(listener net.Listener, certPath, keyPath, fqdn, minimum string) net.Listener {
	return tls.NewListener(listener, NewTLSConfig(certPath, keyPath, fqdn, minimum))
}
