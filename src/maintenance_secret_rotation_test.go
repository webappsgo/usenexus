package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSecretRotationArguments(t *testing.T) {
	confirm, reason, tokenFile, err := parseSecretRotationArguments([]string{"--confirm", "installation_secret", "--reason", "planned maintenance replacement", "--token-file", "-"})
	if err != nil || confirm != "installation_secret" || reason != "planned maintenance replacement" || tokenFile != "-" {
		t.Fatalf("parsed rotation arguments = %q %q %q, %v", confirm, reason, tokenFile, err)
	}
	for _, arguments := range [][]string{
		{"--confirm", "installation_secret"},
		{"--reason", "planned maintenance replacement", "--unknown", "value"},
		{"--reason", "planned maintenance replacement", "--confirm", "a", "--confirm", "b"},
	} {
		if _, _, _, err := parseSecretRotationArguments(arguments); err == nil {
			t.Errorf("accepted invalid rotation arguments %v", arguments)
		}
	}
}

func TestReadSecretRotationTokenRequiresPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operator-token")
	if err := os.WriteFile(path, []byte("  operator-token-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := readSecretRotationToken(path)
	if err != nil || string(token) != "operator-token-value" {
		t.Fatalf("read protected operator token = %q, %v", token, err)
	}
	clear(token)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretRotationToken(path); err == nil || !strings.Contains(err.Error(), "mode 0600") {
		t.Fatalf("read insecure token file error = %v", err)
	}
}
