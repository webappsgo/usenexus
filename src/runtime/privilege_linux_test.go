//go:build linux

package runtime

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
)

func TestFirstPrivilegedPortSelectsOnlyEnabledListeners(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Port = 8080
	cfg.Server.HTTPSPort = 443
	cfg.Server.SSL.Enabled = false
	cfg.NNTP.Mode = "feeder"
	cfg.NNTP.Port = 119
	cfg.NNTP.TLSPort = 563
	cfg.SMTPIn.Port = 25
	if got := firstPrivilegedPort(cfg); got != 119 {
		t.Fatalf("feeder NNTP listener selected privileged port %d, want 119", got)
	}
	cfg.NNTP.Mode = "reader"
	if got := firstPrivilegedPort(cfg); got != 119 {
		t.Fatalf("first privileged listener = %d, want 119", got)
	}
	cfg.Server.Port = 80
	if got := firstPrivilegedPort(cfg); got != 80 {
		t.Fatalf("HTTP privileged listener = %d, want 80", got)
	}
}

func TestSafeServiceDirectoryRejectsUnsafeLocations(t *testing.T) {
	for _, path := range []string{"", "/", ".", "relative/path"} {
		if err := safeDirectory(path); err == nil {
			t.Errorf("safeDirectory(%q) unexpectedly succeeded", path)
		}
	}
	if err := safeDirectory(t.TempDir()); err != nil {
		t.Fatalf("safe temporary path rejected: %v", err)
	}
}

func TestEnsureSystemDirectoryCreatesAndEnforcesMode(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureSystemDirectory(directory, 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("system directory mode = %v, %v; want 0755", info, err)
	}
}

func TestServiceIDMarkerAndMissingAccountHelpers(t *testing.T) {
	id, err := findAvailableServiceID()
	if err != nil || id < 200 || id > 899 {
		t.Fatalf("available service ID = %d, %v", id, err)
	}
	if _, reserved := reservedServiceIDs[id]; reserved {
		t.Fatalf("available service ID %d is reserved", id)
	}
	root, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	configDir := filepath.Join(root, "config", "usenexus")
	marker := serviceUserMarkerPath(configDir)
	if err := writeServiceUserMarker(configDir); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(marker)
	if err != nil || string(contents) != serviceAccountName+"\n" {
		t.Fatalf("service marker = %q, %v", contents, err)
	}
	if info, err := os.Stat(marker); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("service marker permissions = %v, %v", info, err)
	}
	if err := os.WriteFile(marker, []byte("preserve\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeServiceUserMarker(configDir); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(marker)
	if err != nil || string(contents) != "preserve\n" {
		t.Fatalf("existing service marker was overwritten: %q, %v", contents, err)
	}
	missingName := "usenexus-test-missing-" + strconv.Itoa(os.Getpid())
	if _, err := user.Lookup(missingName); err == nil {
		t.Skip("generated test account unexpectedly exists")
	}
	if err := deleteAccountCommand("userdel", "deluser", missingName); err != nil {
		t.Fatalf("missing user removal = %v", err)
	}
	if err := deleteAccountCommand("groupdel", "delgroup", missingName); err != nil {
		t.Fatalf("missing group removal = %v", err)
	}
}

func TestChownTreeExceptLeavesExcludedSubtreeUntouched(t *testing.T) {
	root, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	excluded := filepath.Join(root, "backups")
	for _, path := range []string{filepath.Join(root, "config", "nested"), excluded} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	owned := filepath.Join(root, "config", "nested", "server.yml")
	protected := filepath.Join(excluded, "backup.tar.gz")
	for _, path := range []string{owned, protected} {
		if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(owned, filepath.Join(root, "config", "nested", "linked.yml")); err != nil {
		t.Fatal(err)
	}
	if err := chownTreeExcept(root, excluded, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{owned, protected} {
		info, err := os.Stat(path)
		if err != nil || info.Size() != 4 {
			t.Fatalf("tree entry %s = %v, %v", path, info, err)
		}
	}
}
