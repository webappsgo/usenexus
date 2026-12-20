package paths

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

type Paths struct {
	Config string
	Data   string
	DB     string
	Spool  string
	Cache  string
	Logs   string
	Backup string
}

func Resolve() Paths {
	home, _ := os.UserHomeDir()
	return resolvePaths(isContainer(), runtime.GOOS, home, isRoot())
}

func resolvePaths(container bool, operatingSystem, home string, root bool) Paths {
	if container {
		data := envOr("DATA_DIR", "/data/usenexus")
		return Paths{
			Config: envOr("CONFIG_DIR", "/config/usenexus"),
			Data:   data,
			DB:     envOr("DATABASE_DIR", "/data/db/sqlite"),
			Spool:  filepath.Join(data, "spool"),
			Cache:  envOr("CACHE_DIR", "/data/usenexus/cache"),
			Logs:   envOr("LOG_DIR", "/data/log/usenexus"),
			Backup: envOr("BACKUP_DIR", "/data/backups/usenexus"),
		}
	}
	if operatingSystem == "windows" {
		base := envOr("LOCALAPPDATA", ".")
		data := envOr("DATA_DIR", filepath.Join(base, "webappsgo", "usenexus"))
		return Paths{Config: envOr("CONFIG_DIR", filepath.Join(envOr("APPDATA", base), "webappsgo", "usenexus")), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", filepath.Join(base, "webappsgo", "usenexus", "cache")), Logs: envOr("LOG_DIR", filepath.Join(base, "webappsgo", "usenexus", "logs")), Backup: envOr("BACKUP_DIR", filepath.Join(base, "Backups", "webappsgo", "usenexus"))}
	}
	if operatingSystem == "darwin" {
		if root {
			base := "/Library/Application Support/webappsgo/usenexus"
			data := envOr("DATA_DIR", filepath.Join(base, "data"))
			return Paths{Config: envOr("CONFIG_DIR", base), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", "/Library/Caches/webappsgo/usenexus"), Logs: envOr("LOG_DIR", "/Library/Logs/webappsgo/usenexus"), Backup: envOr("BACKUP_DIR", "/Library/Backups/webappsgo/usenexus")}
		}
		base := filepath.Join(home, "Library", "Application Support", "webappsgo", "usenexus")
		data := envOr("DATA_DIR", base)
		return Paths{Config: envOr("CONFIG_DIR", base), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", filepath.Join(home, "Library", "Caches", "webappsgo", "usenexus")), Logs: envOr("LOG_DIR", filepath.Join(home, "Library", "Logs", "webappsgo", "usenexus")), Backup: envOr("BACKUP_DIR", filepath.Join(home, "Library", "Backups", "webappsgo", "usenexus"))}
	}
	if operatingSystem == "freebsd" || operatingSystem == "openbsd" || operatingSystem == "netbsd" {
		if root {
			data := envOr("DATA_DIR", "/var/db/webappsgo/usenexus")
			return Paths{Config: envOr("CONFIG_DIR", "/usr/local/etc/webappsgo/usenexus"), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", "/var/cache/webappsgo/usenexus"), Logs: envOr("LOG_DIR", "/var/log/webappsgo/usenexus"), Backup: envOr("BACKUP_DIR", "/var/backups/webappsgo/usenexus")}
		}
		base := filepath.Join(home, ".local", "share", "webappsgo", "usenexus")
		data := envOr("DATA_DIR", base)
		return Paths{Config: envOr("CONFIG_DIR", filepath.Join(home, ".config", "webappsgo", "usenexus")), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", filepath.Join(home, ".cache", "webappsgo", "usenexus")), Logs: envOr("LOG_DIR", filepath.Join(home, ".local", "log", "webappsgo", "usenexus")), Backup: envOr("BACKUP_DIR", filepath.Join(home, ".local", "share", "Backups", "webappsgo", "usenexus"))}
	}
	if root {
		data := envOr("DATA_DIR", "/var/lib/webappsgo/usenexus")
		return Paths{Config: envOr("CONFIG_DIR", "/etc/webappsgo/usenexus"), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", "/var/cache/webappsgo/usenexus"), Logs: envOr("LOG_DIR", "/var/log/webappsgo/usenexus"), Backup: envOr("BACKUP_DIR", "/mnt/Backups/webappsgo/usenexus")}
	}
	base := filepath.Join(home, ".local", "share", "webappsgo", "usenexus")
	data := envOr("DATA_DIR", base)
	return Paths{Config: envOr("CONFIG_DIR", filepath.Join(home, ".config", "webappsgo", "usenexus")), Data: data, DB: envOr("DATABASE_DIR", filepath.Join(data, "db")), Spool: filepath.Join(data, "spool"), Cache: envOr("CACHE_DIR", filepath.Join(home, ".cache", "webappsgo", "usenexus")), Logs: envOr("LOG_DIR", filepath.Join(home, ".local", "log", "webappsgo", "usenexus")), Backup: envOr("BACKUP_DIR", filepath.Join(base, "Backups"))}
}

func isContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	content, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	return strings.Contains(string(content), "docker") || strings.Contains(string(content), "containerd") || strings.Contains(string(content), "kubepods")
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func IsPrivileged() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	return isRoot()
}

func isRoot() bool {
	current, err := user.Current()
	return err == nil && current.Uid == "0"
}
