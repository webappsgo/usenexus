package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDatabaseSettingsAcceptsNativeConnectionStrings(t *testing.T) {
	for _, test := range []struct {
		driver string
		value  string
	}{
		{driver: "postgres", value: "host=db.example.test dbname=usenexus"},
		{driver: "mssql", value: "server=db.example.test;database=usenexus"},
		{driver: "sqlite", value: "file:usenexus.db"},
		{driver: "sqlite", value: ":memory:"},
	} {
		settings := DatabaseConfig{Driver: test.driver, URL: test.value}
		if err := ValidateDatabaseSettings(settings); err != nil {
			t.Errorf("ValidateDatabaseSettings(%q, %q): %v", test.driver, test.value, err)
		}
	}
}

func TestSaveDatabaseSettingsProtectsCredentialsAndClearsExplicitly(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  database:\n    driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	current, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	password := "db-" + "password"
	databaseURL := "postgres://" + "db-user" + ":" + password + "@db.example.test/usenexus"
	replacement := DatabaseConfig{Driver: "postgres", URL: databaseURL, Password: password, Host: "db.example.test", Name: "usenexus", Username: "db-user", SSLMode: "require"}
	if err := SaveDatabaseSettings(configPath, current.Database, replacement, false, false, false); err != nil {
		t.Fatalf("SaveDatabaseSettings(): %v", err)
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
	if strings.Contains(string(configData), password) || !strings.Contains(string(secretData), password) {
		t.Fatal("database credentials were not isolated in secrets.yml")
	}
	if info, err := os.Stat(secretPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, %v; want 0600", info, err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Database.Driver != "pgx" || loaded.Database.URL != replacement.URL || loaded.Database.Password != replacement.Password {
		t.Fatalf("database settings failed to reload: %+v", loaded.Database)
	}
	replacement.Password = ""
	if err := SaveDatabaseSettings(configPath, loaded.Database, replacement, false, false, false); err != nil {
		t.Fatalf("SaveDatabaseSettings() with blank password: %v", err)
	}
	loaded, err = Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Database.Password != "db-password" {
		t.Fatal("blank database password replaced the saved credential")
	}
	if err := SaveDatabaseSettings(configPath, loaded.Database, replacement, false, true, false); err != nil {
		t.Fatalf("SaveDatabaseSettings() clearing password: %v", err)
	}
	loaded, err = Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Database.Password != "" {
		t.Fatal("explicitly cleared database password remained configured")
	}
}
