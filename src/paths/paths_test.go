package paths

import (
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveUsesContainerEnvironmentOverrides(t *testing.T) {
	want := Paths{
		Config: "/custom/config",
		Data:   "/custom/data",
		DB:     "/custom/db",
		Spool:  "/custom/data/spool",
		Cache:  "/custom/cache",
		Logs:   "/custom/logs",
		Backup: "/custom/backups",
	}
	for key, value := range map[string]string{
		"CONFIG_DIR":   want.Config,
		"DATA_DIR":     want.Data,
		"DATABASE_DIR": want.DB,
		"CACHE_DIR":    want.Cache,
		"LOG_DIR":      want.Logs,
		"BACKUP_DIR":   want.Backup,
	} {
		t.Setenv(key, value)
	}
	t.Setenv("SPOOL_DIR", "/ignored/undeclared-spool")
	if got := Resolve(); got != want {
		t.Fatalf("Resolve() = %+v, want %+v", got, want)
	}
}

func TestResolvePathsPlatformBranches(t *testing.T) {
	for _, name := range []string{"CONFIG_DIR", "DATA_DIR", "DATABASE_DIR", "DB_DIR", "SPOOL_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "LOCALAPPDATA", "APPDATA"} {
		t.Setenv(name, "")
	}
	tests := []struct {
		name, operatingSystem, home string
		container, root             bool
		want                        Paths
	}{
		{name: "container", operatingSystem: "linux", container: true, want: Paths{Config: "/config/usenexus", Data: "/data/usenexus", DB: "/data/usenexus/db", Spool: "/data/usenexus/spool", Cache: "/data/usenexus/cache", Logs: "/data/log/usenexus", Backup: "/data/backups/usenexus"}},
		{name: "windows user", operatingSystem: "windows", home: `C:\Users\test`, want: Paths{Config: filepath.Join(".", "webappsgo", "usenexus"), Data: filepath.Join(".", "webappsgo", "usenexus"), DB: filepath.Join(".", "webappsgo", "usenexus", "db"), Spool: filepath.Join(".", "webappsgo", "usenexus", "spool"), Cache: filepath.Join(".", "webappsgo", "usenexus", "cache"), Logs: filepath.Join(".", "webappsgo", "usenexus", "logs"), Backup: filepath.Join(".", "Backups", "webappsgo", "usenexus")}},
		{name: "macOS user", operatingSystem: "darwin", home: "/Users/test", want: Paths{Config: filepath.Join("/Users/test", "Library", "Application Support", "webappsgo", "usenexus"), Data: filepath.Join("/Users/test", "Library", "Application Support", "webappsgo", "usenexus"), DB: filepath.Join("/Users/test", "Library", "Application Support", "webappsgo", "usenexus", "db"), Spool: filepath.Join("/Users/test", "Library", "Application Support", "webappsgo", "usenexus", "spool"), Cache: filepath.Join("/Users/test", "Library", "Caches", "webappsgo", "usenexus"), Logs: filepath.Join("/Users/test", "Library", "Logs", "webappsgo", "usenexus"), Backup: filepath.Join("/Users/test", "Library", "Backups", "webappsgo", "usenexus")}},
		{name: "macOS root", operatingSystem: "darwin", root: true, want: Paths{Config: "/Library/Application Support/webappsgo/usenexus", Data: "/Library/Application Support/webappsgo/usenexus/data", DB: "/Library/Application Support/webappsgo/usenexus/data/db", Spool: "/Library/Application Support/webappsgo/usenexus/data/spool", Cache: "/Library/Caches/webappsgo/usenexus", Logs: "/Library/Logs/webappsgo/usenexus", Backup: "/Library/Backups/webappsgo/usenexus"}},
		{name: "unix root", operatingSystem: "linux", root: true, want: Paths{Config: "/etc/webappsgo/usenexus", Data: "/var/lib/webappsgo/usenexus", DB: "/var/lib/webappsgo/usenexus/db", Spool: "/var/lib/webappsgo/usenexus/spool", Cache: "/var/cache/webappsgo/usenexus", Logs: "/var/log/webappsgo/usenexus", Backup: "/mnt/Backups/webappsgo/usenexus"}},
		{name: "freebsd user", operatingSystem: "freebsd", home: "/home/test", want: Paths{Config: filepath.Join("/home/test", ".config", "webappsgo", "usenexus"), Data: filepath.Join("/home/test", ".local", "share", "webappsgo", "usenexus"), DB: filepath.Join("/home/test", ".local", "share", "webappsgo", "usenexus", "db"), Spool: filepath.Join("/home/test", ".local", "share", "webappsgo", "usenexus", "spool"), Cache: filepath.Join("/home/test", ".cache", "webappsgo", "usenexus"), Logs: filepath.Join("/home/test", ".local", "log", "webappsgo", "usenexus"), Backup: filepath.Join("/home/test", ".local", "share", "webappsgo", "usenexus", "Backups")}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := resolvePaths(test.container, test.operatingSystem, test.home, test.root); got != test.want {
				t.Fatalf("resolvePaths() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestEnvironmentFallbackAndPrivilegeDetection(t *testing.T) {
	t.Setenv("USENEXUS_TEST_PATH", "")
	if got := envOr("USENEXUS_TEST_PATH", "/fallback"); got != "/fallback" {
		t.Fatalf("empty environment override = %q", got)
	}
	t.Setenv("USENEXUS_TEST_PATH", "/configured")
	if got := envOr("USENEXUS_TEST_PATH", "/fallback"); got != "/configured" {
		t.Fatalf("configured environment override = %q", got)
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	wantRoot := current.Uid == "0"
	if isRoot() != wantRoot {
		t.Fatalf("isRoot() = %t, want %t", isRoot(), wantRoot)
	}
	wantPrivileged := runtime.GOOS != "windows" && wantRoot
	if IsPrivileged() != wantPrivileged {
		t.Fatalf("IsPrivileged() = %t, want %t", IsPrivileged(), wantPrivileged)
	}
}
