package overlay

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tored25519 "github.com/cretz/bine/torutil/ed25519"
)

// ParseTorKeyMaterial validates Tor v3 key files and derives their onion address.
func ParseTorKeyMaterial(secret, public, hostname []byte) (string, error) {
	material, err := parseTorKeyMaterial(secret, public, hostname)
	if err != nil {
		return "", err
	}
	return material.Address, nil
}

// ImportTorKeyCandidate validates and stores external Tor keys without activating them.
func (m *Manager) ImportTorKeyCandidate(secret, public, hostname []byte) (string, error) {
	material, err := parseTorKeyMaterial(secret, public, hostname)
	if err != nil {
		return "", err
	}
	m.mu.RLock()
	dataDir := m.dataDir
	m.mu.RUnlock()
	if dataDir == "" {
		return "", errors.New("the Tor data directory is unavailable")
	}
	if err := m.saveVanityCandidate(dataDir, material); err != nil {
		return "", err
	}
	return material.Address, nil
}

func parseTorKeyMaterial(secret, public, hostname []byte) (torKeyMaterial, error) {
	if len(secret) != 96 || !validTorKeyHeader(secret[:32], torSecretHeader) {
		return torKeyMaterial{}, errors.New("the Tor secret key file has an invalid format")
	}
	private := tored25519.PrivateKey(append([]byte(nil), secret[32:]...))
	if len(private) != tored25519.PrivateKeySize {
		return torKeyMaterial{}, errors.New("the Tor secret key has an invalid size")
	}
	derivedPublic := []byte(private.PublicKey())
	if len(public) > 0 {
		if len(public) != 64 || !validTorKeyHeader(public[:32], torPublicHeader) || !equalBytes(public[32:], derivedPublic) {
			return torKeyMaterial{}, errors.New("the Tor public key does not match the secret key")
		}
	}
	address := torV3Address(derivedPublic)
	if len(hostname) > 0 && strings.TrimSpace(string(hostname)) != address {
		return torKeyMaterial{}, errors.New("the Tor hostname does not match the key files")
	}
	return torKeyMaterial{Address: address, Secret: []byte(private), Public: append([]byte(nil), derivedPublic...)}, nil
}

func readTorKeyMaterial(directory string) (torKeyMaterial, error) {
	secret, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_secret_key"))
	if err != nil {
		return torKeyMaterial{}, fmt.Errorf("read Tor secret key: %w", err)
	}
	public, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_public_key"))
	if err != nil {
		return torKeyMaterial{}, fmt.Errorf("read Tor public key: %w", err)
	}
	hostname, err := os.ReadFile(filepath.Join(directory, "hostname"))
	if err != nil {
		return torKeyMaterial{}, fmt.Errorf("read Tor hostname: %w", err)
	}
	return parseTorKeyMaterial(secret, public, hostname)
}

func validTorKeyHeader(value []byte, header string) bool {
	if len(value) != 32 || !strings.HasPrefix(string(value), header) {
		return false
	}
	for _, suffix := range value[len(header):] {
		if suffix != 0 {
			return false
		}
	}
	return true
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var mismatch byte
	for i := range left {
		mismatch |= left[i] ^ right[i]
	}
	return mismatch == 0
}
