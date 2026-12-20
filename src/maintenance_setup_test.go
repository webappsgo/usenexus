package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestRunMaintenanceSetupInitializesOnlyMissingToken(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), DB: filepath.Join(root, "data", "db")}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(configFile); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runMaintenanceSetup("usenexus", resolved, nil, strings.NewReader(""), &output, false, true); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(strings.TrimPrefix(output.String(), "Initial usenexus setup token: "))
	if len(token) != 32 || token == output.String() {
		t.Fatalf("unexpected setup token output: %q", output.String())
	}
	got, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("first-run setup modified the existing configuration")
	}
	digest := sha256.Sum256([]byte(token))
	stored, _, err := config.ReadSetupTokenFile(filepath.Join(resolved.Config, "setup_token.txt"))
	if err != nil || stored != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored setup token digest = %q, error = %v", stored, err)
	}
}

func TestRunMaintenanceSetupRequiresInteractiveTerminal(t *testing.T) {
	err := runMaintenanceSetup("usenexus", paths.Paths{}, nil, strings.NewReader(""), &bytes.Buffer{}, true, false)
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("runMaintenanceSetup error = %v", err)
	}
}

func TestRunMaintenanceSetupStartsCredentialRecovery(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), DB: filepath.Join(root, "data", "db")}
	if _, err := config.EnsureFile(resolved.Config); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(context.Background(), "sqlite", "", resolved.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreatePrimaryAdmin(context.Background(), store.Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	input := strings.NewReader("credentials\nRECOVER CREDENTIALS\n")
	if err := runMaintenanceSetup("usenexus", resolved, nil, input, &output, true, true); err != nil {
		t.Fatal(err)
	}
	outputText := output.String()
	tokenLabel := "Primary administrator recovery token: "
	labelIndex := strings.LastIndex(outputText, tokenLabel)
	if labelIndex < 0 {
		t.Fatalf("recovery token was not disclosed: %q", outputText)
	}
	token := strings.TrimSpace(outputText[labelIndex+len(tokenLabel):])
	digest := sha256.Sum256([]byte(token))
	stored, scope, err := config.ReadSetupTokenFile(filepath.Join(resolved.Config, "setup_token.txt"))
	if err != nil || scope != "credentials" || stored != hex.EncodeToString(digest[:]) {
		t.Fatalf("recovery marker = %q, scope %q, error %v", stored, scope, err)
	}
}
