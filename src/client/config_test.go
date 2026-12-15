package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestClientConfigPathsAndPermissions(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config-home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data-home"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache-home"))
	configDir, err := defaultConfigDir()
	if err != nil || configDir != filepath.Join(root, "config-home", "webappsgo", "usenexus") {
		t.Fatalf("default config directory = %q, %v", configDir, err)
	}
	dataDir, err := defaultDataDir()
	if err != nil || dataDir != filepath.Join(root, "data-home", "webappsgo", "usenexus") {
		t.Fatalf("default data directory = %q, %v", dataDir, err)
	}
	cacheDir, err := defaultCacheDir()
	if err != nil || cacheDir != filepath.Join(root, "cache-home", "webappsgo", "usenexus") {
		t.Fatalf("default cache directory = %q, %v", cacheDir, err)
	}
	logDir, err := defaultLogDir()
	if err != nil || logDir == "" {
		t.Fatalf("default log directory = %q, %v", logDir, err)
	}
	if err := ensureClientDirs(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir} {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Errorf("client directory %q mode=%v error=%v", dir, info, err)
		}
	}
	logInfo, err := os.Stat(filepath.Join(logDir, "cli.log"))
	if err != nil || logInfo.Mode().Perm() != 0600 {
		t.Fatalf("CLI log mode=%v error=%v", logInfo, err)
	}
	if got, err := resolveConfigPath(""); err != nil || got != filepath.Join(configDir, "cli.yml") {
		t.Fatalf("default config path = %q, %v", got, err)
	}
	if got, err := resolveConfigPath("profile"); err != nil || got != filepath.Join(configDir, "profile.yml") {
		t.Fatalf("profile config path = %q, %v", got, err)
	}
	if got, err := resolveConfigPath("~/private.yml"); err != nil || got != filepath.Join(os.Getenv("HOME"), "private.yml") {
		t.Fatalf("home config path = %q, %v", got, err)
	}
	profile := filepath.Join(configDir, "existing.yaml")
	if err := os.WriteFile(profile, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveConfigPath("existing"); err != nil || got != profile {
		t.Fatalf("existing YAML profile path = %q, %v", got, err)
	}
	if got, err := resolveConfigPath("profile.json"); err != nil || got != filepath.Join(configDir, "profile.json") {
		t.Fatalf("explicit config extension path = %q, %v", got, err)
	}
}

func TestClientDefaultDirectoriesUseHomeFallbacks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	for name, want := range map[string]string{
		"config": filepath.Join(root, ".config", "webappsgo", "usenexus"),
		"data":   filepath.Join(root, ".local", "share", "webappsgo", "usenexus"),
		"cache":  filepath.Join(root, ".cache", "webappsgo", "usenexus"),
		"logs":   filepath.Join(root, ".local", "log", "webappsgo", "usenexus"),
	} {
		var got string
		var err error
		switch name {
		case "config":
			got, err = defaultConfigDir()
		case "data":
			got, err = defaultDataDir()
		case "cache":
			got, err = defaultCacheDir()
		case "logs":
			got, err = defaultLogDir()
		}
		if err != nil || got != want {
			t.Errorf("default %s directory = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestClientConfigLoadSaveAndDuration(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cli.yml")
	cfg, err := loadCLIConfig(path)
	if err != nil || cfg.Server.APIVersion != "v1" || cfg.Server.Timeout != durationValue(30*time.Second) || cfg.TUI.Theme != "dark" {
		t.Fatalf("default CLI config = %+v, %v", cfg, err)
	}
	cfg.Auth.Token = "secret-token"
	cfg.Server.Timeout = durationValue(45 * time.Second)
	cfg.Update.Auto = true
	if err := saveCLIConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved CLI config permissions = %v, %v", info, err)
	}
	loaded, err := loadCLIConfig(path)
	if err != nil || loaded.Auth.Token != "secret-token" || loaded.Server.Timeout != durationValue(45*time.Second) || !loaded.Update.Auto || loaded.Update.CheckInterval != "per_invocation" {
		t.Fatalf("loaded CLI config = %+v, %v", loaded, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCLIConfig(path); err == nil {
		t.Fatal("group-readable CLI config was accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server: [broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCLIConfig(path); err == nil {
		t.Fatal("malformed CLI YAML was accepted")
	}
	var duration durationValue
	if err := yaml.Unmarshal([]byte("45s"), &duration); err != nil || time.Duration(duration) != 45*time.Second {
		t.Fatalf("duration unmarshal = %s, %v", time.Duration(duration), err)
	}
	if err := yaml.Unmarshal([]byte("[45s]"), &duration); err == nil {
		t.Fatal("non-scalar duration was accepted")
	}
	if data, err := yaml.Marshal(duration); err != nil || string(data) != "45s\n" {
		t.Fatalf("duration marshal = %q, %v", data, err)
	}
}

func TestClearCachedTokenRemovesBothTokenFiles(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	configPath := filepath.Join(root, "webappsgo", "usenexus", "cli.yml")
	tokenPath := filepath.Join(root, "external-token")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, []byte("sensitive-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), "token"), []byte("cached-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := clientConfig{}
	cfg.Auth.Token = "cached-token"
	cfg.Auth.TokenFile = tokenPath
	if err := saveCLIConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := clearCachedToken(configPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadCLIConfig(configPath)
	if err != nil || loaded.Auth.Token != "" {
		t.Fatalf("cleared token config = %+v, %v", loaded.Auth, err)
	}
	for _, path := range []string{tokenPath, filepath.Join(filepath.Dir(configPath), "token")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("token file %q remains: %v", path, err)
		}
	}
}
