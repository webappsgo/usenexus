package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateCacheSettings(t *testing.T) {
	valid := Default().Server.Cache
	valid.Type = "redis"
	valid.URL = "rediss://cache.example.test:6379/2"
	if err := ValidateCacheSettings(valid); err != nil {
		t.Fatalf("valid cache settings rejected: %v", err)
	}
	tests := []struct {
		name     string
		settings CacheConfig
	}{
		{name: "unknown type", settings: CacheConfig{Type: "memcached"}},
		{name: "invalid URL scheme", settings: CacheConfig{Type: "redis", URL: "http://cache.example.test"}},
		{name: "invalid URL database", settings: CacheConfig{Type: "redis", URL: "redis://cache.example.test/nope"}},
		{name: "invalid port", settings: CacheConfig{Type: "redis", Port: 65536}},
		{name: "invalid pool bounds", settings: CacheConfig{Type: "redis", PoolSize: 3, MinIdle: 4}},
		{name: "invalid timeout", settings: CacheConfig{Type: "redis", Timeout: "soon"}},
		{name: "invalid TTL", settings: CacheConfig{Type: "redis", TTL: "0s"}},
		{name: "unpaired TLS certificate", settings: CacheConfig{Type: "redis", TLSCert: "client.pem"}},
		{name: "TLS CA with TLS disabled", settings: cacheWithTLSCA()},
		{name: "cluster without nodes", settings: CacheConfig{Type: "redis", Cluster: true}},
		{name: "invalid cluster node", settings: CacheConfig{Type: "redis", Cluster: true, ClusterNodes: []string{"cache.example.test"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateCacheSettings(test.settings); err == nil {
				t.Fatal("invalid cache settings accepted")
			}
		})
	}
}

func cacheWithTLSCA() CacheConfig {
	disabled := false
	return CacheConfig{Type: "redis", TLSCA: "ca.pem", TLS: &disabled}
}

func TestSaveCacheSettingsKeepsCredentialsOutOfConfigAndPreservesBlankFields(t *testing.T) {
	t.Setenv("CACHE_URL", "")
	t.Setenv("CACHE_PASSWORD", "")
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  fqdn: news.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Cache
	settings.Type = "redis"
	settings.URL = "redis://cache-user:url-secret@cache.example.test:6379/1"
	settings.Password = "field-secret"
	settings.Prefix = "usenexus-test:"
	if err := SaveCacheSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	secretData, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []string{"url-secret", "field-secret"} {
		if strings.Contains(string(configData), credential) {
			t.Fatalf("credential %q was written to configuration", credential)
		}
		if !strings.Contains(string(secretData), credential) {
			t.Fatalf("credential %q was not saved in secrets.yml", credential)
		}
	}
	if info, err := os.Stat(secretPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, %v; want 0600", info, err)
	}

	blank := settings
	blank.URL = ""
	blank.Password = ""
	if err := SaveCacheSettings(configPath, blank); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Cache.URL != settings.URL || loaded.Server.Cache.Password != settings.Password {
		t.Fatal("blank cache credentials replaced the saved values")
	}
}

func TestSaveCacheSettingsCredentialPolicyClearsOnlySelectedSecrets(t *testing.T) {
	t.Setenv("CACHE_URL", "")
	t.Setenv("CACHE_PASSWORD", "")
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Cache
	settings.Type = "redis"
	settings.URL = "redis://user:url-secret@cache.example.test/0"
	settings.Password = "field-secret"
	if err := SaveCacheSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	if err := SaveCacheSettingsWithCredentialPolicy(configPath, settings, true, false); err == nil {
		t.Fatal("cache URL replacement and clearing succeeded in one update")
	}
	settings.URL = ""
	if err := SaveCacheSettingsWithCredentialPolicy(configPath, settings, true, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Cache.URL != "" || loaded.Server.Cache.Password != "field-secret" {
		t.Fatalf("credential policy result URL=%q password preserved=%t", loaded.Server.Cache.URL, loaded.Server.Cache.Password == "field-secret")
	}
	settings.Password = ""
	if err := SaveCacheSettingsWithCredentialPolicy(configPath, settings, false, true); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Cache.Password != "" {
		t.Fatal("cleared cache password remained configured")
	}
}

func TestSaveCacheSettingsRestoresSecretsOnConfigWriteFailure(t *testing.T) {
	t.Setenv("CACHE_URL", "")
	t.Setenv("CACHE_PASSWORD", "")
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stopWriter := RegisterSharedAreaWriter(configPath, func(_ string, _ string, _, _ []byte) error {
		return os.ErrPermission
	})
	defer stopWriter()
	settings := Default().Server.Cache
	settings.Type = "redis"
	settings.Password = "new-secret"
	if err := SaveCacheSettings(configPath, settings); err == nil {
		t.Fatal("cache setting save unexpectedly succeeded")
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	if _, err := os.Stat(secretPath); !os.IsNotExist(err) {
		t.Fatalf("failed save left a secrets file: %v", err)
	}
}
