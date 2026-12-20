package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareCLIVersionsByChannel(t *testing.T) {
	cases := []struct {
		channel string
		left    string
		right   string
		want    int
	}{
		{"stable", "1.10.0", "1.9.9", 1},
		{"stable", "2.0.0", "2.0.0", 0},
		{"stable", "1.2.3", "1.2.4", -1},
		{"beta", "20261201120000-beta", "20261201115959-beta", 1},
		{"beta", "1.3.0-beta", "1.2.9-beta", 1},
		{"beta", "1.2.3-beta", "1.2.3-beta", 0},
		{"devel", "abcdef1", "abcdef1", 0},
		{"devel", "abcdef2", "abcdef1", 1},
	}
	for _, test := range cases {
		got, err := compareCLIVersions(test.channel, test.left, test.right)
		if err != nil || got != test.want {
			t.Errorf("compareCLIVersions(%q, %q, %q) = %d, %v; want %d", test.channel, test.left, test.right, got, err, test.want)
		}
	}
	for _, test := range []struct{ channel, value string }{
		{"stable", "1.2-beta"},
		{"beta", "1.2.3"},
		{"beta", "20261201120000"},
		{"devel", "devel"},
	} {
		if validCLIVersion(test.channel, test.value) {
			t.Errorf("validCLIVersion(%q, %q) accepted a malformed version", test.channel, test.value)
		}
	}
	if _, err := compareCLIVersions("beta", "20261201120000-beta", "1.2.3-beta"); err == nil {
		t.Fatal("incomparable beta formats were ordered")
	}
}

func TestEvaluateCLIMinimumIgnoresIncomparableCLIAndRequiresServerFormat(t *testing.T) {
	forced, mismatch, err := evaluateCLIMinimum("stable", "1.2.0", "20261201120000-beta", "1.1.0")
	if err != nil || forced || !mismatch {
		t.Fatalf("cross-channel minimum = forced %t, mismatch %t, error %v", forced, mismatch, err)
	}
	forced, mismatch, err = evaluateCLIMinimum("beta", "1.3.0-beta", "1.2.0-beta", "1.2.5-beta")
	if err != nil || !forced || mismatch {
		t.Fatalf("same-format beta minimum = forced %t, mismatch %t, error %v", forced, mismatch, err)
	}
	if _, _, err := evaluateCLIMinimum("beta", "20261201120000-beta", "20261201115959-beta", "1.2.0-beta"); err == nil {
		t.Fatal("minimum with a different beta format was accepted")
	}
}

func TestExtractCLIUpdateRestart(t *testing.T) {
	args, previous, err := extractCLIUpdateRestart([]string{"--version", "--internal-cli-update-from=1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "--version" || previous != "1.2.3" {
		t.Fatalf("extractCLIUpdateRestart() = %v, %q", args, previous)
	}
	for _, test := range []struct {
		name string
		args []string
	}{
		{name: "empty", args: []string{"--internal-cli-update-from="}},
		{name: "duplicate", args: []string{"--internal-cli-update-from=1.2.3", "--internal-cli-update-from=1.2.4"}},
		{name: "too long", args: []string{"--internal-cli-update-from=" + strings.Repeat("a", 129)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := extractCLIUpdateRestart(test.args); err == nil {
				t.Fatal("invalid update marker was accepted")
			}
		})
	}
}

func TestDiscoverCLIUpdateReadsEnvelopePlatformAndMinimum(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "missing token", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Accept-Language") != "es" {
			http.Error(w, "missing language", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"cli_versions":{"linux-amd64":{"version":"1.2.3","sha256":"`+strings.Repeat("a", 64)+`"}},"cli_min_version":"1.2.0"}}`)
	}))
	defer server.Close()

	discovery, err := discoverCLIUpdate(context.Background(), server.URL, "test-token", "linux", "amd64", "es")
	if err != nil {
		t.Fatal(err)
	}
	if discovery.Release.Version != "1.2.3" || discovery.Release.SHA256 != strings.Repeat("a", 64) || discovery.Minimum != "1.2.0" {
		t.Fatalf("discovery = %+v", discovery)
	}
}

func TestVerifyCLIUpdateChecksum(t *testing.T) {
	path := filepath.Join(t.TempDir(), "candidate")
	contents := []byte("verified update")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	if err := verifyCLIUpdateChecksum(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatalf("valid checksum rejected: %v", err)
	}
	if err := verifyCLIUpdateChecksum(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched checksum was accepted")
	}
}

func TestReplaceCLIUpdateAtomicallyPreservesPermissions(t *testing.T) {
	directory := t.TempDir()
	current := filepath.Join(directory, "usenexus-cli")
	candidate := filepath.Join(directory, "candidate")
	if err := os.WriteFile(current, []byte("old"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCLIUpdate(current, candidate, 0750); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(current)
	if err != nil || string(contents) != "new" {
		t.Fatalf("installed bytes = %q, %v", contents, err)
	}
	info, err := os.Stat(current)
	if err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("installed permissions = %v, %v", info, err)
	}
}

func TestCLIUpdateTempDirectoryUsesProjectScopedRunPath(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	path, err := cliUpdateTempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(path, filepath.Join(root, "webappsgo", "usenexus", "runs")+string(filepath.Separator)) {
		t.Fatalf("update temp path = %q", path)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("update temp permissions = %v, %v", info, err)
	}
}

func TestCLIUpdateAuditEventIsPrintedWhenLogDirectoryCannotBeCreated(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, ".local"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writeEnd
	defer func() { os.Stderr = previousStderr }()
	logCLIUpdateEvent("cli.update_completed", map[string]string{"old_version": "1.0.0", "new_version": "1.1.0", "platform": "linux-amd64"})
	if err := writeEnd.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(readEnd)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), `"event":"cli.update_completed"`) || !strings.Contains(string(output), "CLI update audit log unavailable") {
		t.Fatalf("stderr did not contain audit event and log failure: %s", output)
	}
}
