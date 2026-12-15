package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCLIBinaryDownloadSettingsFromMaintenanceAreaFile(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  api_version: v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	settings := "cli:\n  binary_download:\n    dir: /srv/usenexus-cli\n    require_auth: true\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "maintenance.yml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CLI.BinaryDownload.Dir != "/srv/usenexus-cli" || !loaded.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI download settings = %+v", loaded.CLI.BinaryDownload)
	}
	defaults := Default()
	if defaults.CLI.BinaryDownload.Dir != "{data_dir}/cli" || defaults.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI download defaults = %+v", defaults.CLI.BinaryDownload)
	}
}
