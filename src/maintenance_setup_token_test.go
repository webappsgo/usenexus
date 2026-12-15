package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
)

func TestRunMaintenanceSetupTokenRequiresRootAndTTY(t *testing.T) {
	resolved := paths.Paths{Config: t.TempDir()}
	for _, test := range []struct {
		name        string
		elevated    bool
		interactive bool
		want        string
	}{
		{name: "unprivileged", interactive: true, want: "requires root"},
		{name: "non-interactive", elevated: true, want: "interactive terminal"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			err := runMaintenanceSetupToken(resolved, nil, &output, test.elevated, test.interactive)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
			if output.Len() != 0 {
				t.Fatalf("refused rotation disclosed output: %q", output.String())
			}
		})
	}
}

func TestRunMaintenanceSetupTokenRotatesOnlyPendingDigest(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		DB:     filepath.Join(root, "data", "db"),
	}
	if _, err := config.EnsureFile(resolved.Config); err != nil {
		t.Fatal(err)
	}
	oldDigest, _, oldToken, err := config.EnsureSetupToken(resolved.Config)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runMaintenanceSetupToken(resolved, nil, &output, true, true); err != nil {
		t.Fatal(err)
	}
	newToken := strings.TrimSpace(strings.TrimPrefix(output.String(), "Initial usenexus setup token: "))
	if newToken == "" || newToken == output.String() || newToken == oldToken {
		t.Fatalf("unexpected token disclosure: %q", output.String())
	}
	contents, err := os.ReadFile(filepath.Join(resolved.Config, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(newToken))
	if string(contents) != hex.EncodeToString(digest[:])+"\n" || string(contents) == oldDigest+"\n" {
		t.Fatal("rotation did not replace the pending token digest")
	}
}
