package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekDirectorySettingsMergesDropInsInFilenameOrder(t *testing.T) {
	dir := t.TempDir()
	base := "data:\n  dir: /base/data\ncache:\n  dir: /base/cache\nlog:\n  dir: /base/log\nbackup:\n  dir: /base/backup\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropIns := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"20-paths.yaml":   "data:\n  dir: /second/data\nlog:\n  dir: /second/log\n",
		"10-paths.yml":    "data:\n  dir: /first/data\ncache:\n  dir: /first/cache\n",
		"ignored.yml.bak": "backup:\n  dir: /ignored/backup\n",
	} {
		if err := os.WriteFile(filepath.Join(dropIns, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := PeekDirectorySettings(dir)
	want := DirectorySettings{Data: "/second/data", Cache: "/first/cache", Log: "/second/log", Backup: "/base/backup"}
	if got != want {
		t.Fatalf("PeekDirectorySettings() = %+v, want %+v", got, want)
	}
}
