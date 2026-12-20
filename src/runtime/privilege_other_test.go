//go:build !linux && !windows

package runtime

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestPreparePlatformDirectoriesAppliesAuditGroupPermissions(t *testing.T) {
	primaryGroup, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("look up current primary group: %v", err)
	}
	options, identity, audit := platformAuditTestOptions(t)
	audit.Group = primaryGroup.Name
	if err := preparePlatformDirectories(options, identity, audit); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Stat(options.LogDir)
	if err != nil || directory.Mode().Perm() != 0750 || directory.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("group audit directory mode = %v, %v", directory, err)
	}
	file, err := os.Stat(filepath.Join(options.LogDir, audit.Filename))
	if err != nil || file.Mode().Perm() != 0640 {
		t.Fatalf("group audit file mode = %v, %v", file, err)
	}
}

func TestPreparePlatformDirectoriesKeepsAuditPrivateWithoutGroup(t *testing.T) {
	options, identity, audit := platformAuditTestOptions(t)
	if err := preparePlatformDirectories(options, identity, audit); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Stat(options.LogDir)
	if err != nil || directory.Mode().Perm() != 0755 || directory.Mode()&os.ModeSetgid != 0 {
		t.Fatalf("private audit directory mode = %v, %v", directory, err)
	}
	file, err := os.Stat(filepath.Join(options.LogDir, audit.Filename))
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatalf("private audit file mode = %v, %v", file, err)
	}
}

func platformAuditTestOptions(t *testing.T) (Options, platformServiceIdentity, config.AuditLogConfig) {
	t.Helper()
	root := t.TempDir()
	options := Options{
		ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"),
		DatabasePath: filepath.Join(root, "data", "db"), SpoolDir: filepath.Join(root, "data", "spool"),
		CacheDir: filepath.Join(root, "cache"), LogDir: filepath.Join(root, "logs"),
	}
	if err := os.MkdirAll(options.LogDir, 0777); err != nil {
		t.Fatal(err)
	}
	audit := config.DefaultAuditLogConfig()
	audit.Filename = "events.log"
	if err := os.WriteFile(filepath.Join(options.LogDir, audit.Filename), []byte("existing audit"), 0644); err != nil {
		t.Fatal(err)
	}
	return options, platformServiceIdentity{uid: os.Getuid(), gid: os.Getgid()}, audit
}
