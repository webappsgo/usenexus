package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ValidateDatabaseSettings validates the supported database connection fields.
func ValidateDatabaseSettings(settings DatabaseConfig) error {
	driver := strings.ToLower(strings.TrimSpace(settings.Driver))
	switch driver {
	case "sqlite", "libsql", "postgres", "postgresql", "pgx", "mysql", "mariadb", "mssql", "sqlserver":
	default:
		return errors.New("database driver must be sqlite, libsql, postgres, mysql, mariadb, or mssql")
	}
	if settings.Port < 0 || settings.Port > 65535 {
		return errors.New("database port must be between 1 and 65535 when set")
	}
	mode := strings.ToLower(strings.TrimSpace(settings.SSLMode))
	switch mode {
	case "", "disable", "prefer", "require", "verify-ca", "verify-full":
	default:
		return errors.New("database ssl_mode is unsupported")
	}
	if raw := strings.TrimSpace(settings.URL); raw != "" {
		urlDriver := databaseDriverForConnectionString(raw)
		sqliteConnection := driver == "sqlite" && (raw == ":memory:" || strings.HasPrefix(raw, "file:") || strings.HasPrefix(strings.ToLower(raw), "sqlite:"))
		if urlDriver == "" && !sqliteConnection {
			return errors.New("database url is invalid")
		}
		if !sqliteConnection && !databaseDriverMatchesURL(driver, urlDriver) {
			return errors.New("database url does not match the selected driver")
		}
		if parsed, err := url.Parse(raw); err == nil && parsed.Fragment != "" {
			return errors.New("database url must not contain a fragment")
		}
	}
	if driver == "sqlite" && settings.URL == "" && (settings.Host != "" || settings.Port != 0 || settings.Name != "" || settings.Username != "" || settings.Password != "") {
		return errors.New("SQLite does not accept network database fields")
	}
	return nil
}

// SaveDatabaseSettings writes connection fields and write-only credentials safely.
func SaveDatabaseSettings(configPath string, current, replacement DatabaseConfig, clearURL, clearPassword, clearToken bool) (resultErr error) {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("server configuration path is required")
	}
	if clearURL && replacement.URL != "" || clearPassword && replacement.Password != "" || clearToken && replacement.Token != "" {
		return errors.New("database credentials cannot be replaced and cleared in the same update")
	}
	if replacement.URL == "" && !clearURL {
		replacement.URL = current.URL
	}
	if replacement.Password == "" && !clearPassword {
		replacement.Password = current.Password
	}
	if replacement.Token == "" && !clearToken {
		replacement.Token = current.Token
	}
	if err := ValidateDatabaseSettings(replacement); err != nil {
		return err
	}
	snapshots, err := snapshotDatabaseSettingsFiles(configPath)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		if restoreErr := restoreCacheSettingsFiles(snapshots); restoreErr != nil {
			return errors.Join(cause, fmt.Errorf("restore previous database settings: %w", restoreErr))
		}
		return cause
	}
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return err
	}
	secrets, err := readCacheSecretDocument(secretPath)
	if err != nil {
		return err
	}
	secretDatabase := ensureYAMLMapValue(secrets.Content[0], "db")
	writeCredential := func(key, value string, clearValue bool) {
		if clearValue {
			removeYAMLMapValue(secretDatabase, key)
		} else if value != "" {
			setYAMLScalar(secretDatabase, key, value, "!!str")
		}
	}
	writeCredential("url", replacement.URL, clearURL)
	writeCredential("password", replacement.Password, clearPassword)
	writeCredential("token", replacement.Token, clearToken)
	if clearURL || clearPassword || clearToken || replacement.URL != "" || replacement.Password != "" || replacement.Token != "" {
		if err := saveYAMLConfig(secretPath, &secrets); err != nil {
			return rollback(fmt.Errorf("save database credentials: %w", err))
		}
		if err := os.Chmod(secretPath, 0600); err != nil {
			return rollback(fmt.Errorf("protect database credentials: %w", err))
		}
	}
	serverDocumentPath, document, err := readAreaDocumentForSave(configPath, "server.yml")
	if err != nil {
		return rollback(err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	database := ensureYAMLMapValue(server, "database")
	setYAMLScalar(database, "driver", strings.ToLower(strings.TrimSpace(replacement.Driver)), "!!str")
	removeYAMLMapValue(database, "url")
	removeYAMLMapValue(database, "password")
	removeYAMLMapValue(database, "token")
	setYAMLScalar(database, "host", replacement.Host, "!!str")
	if replacement.Port == 0 {
		removeYAMLMapValue(database, "port")
	} else {
		setYAMLScalar(database, "port", fmt.Sprint(replacement.Port), "!!int")
	}
	setYAMLScalar(database, "name", replacement.Name, "!!str")
	setYAMLScalar(database, "username", replacement.Username, "!!str")
	setYAMLScalar(database, "sslmode", replacement.SSLMode, "!!str")
	if err := saveYAMLConfig(serverDocumentPath, document); err != nil {
		return rollback(fmt.Errorf("save database connection settings: %w", err))
	}
	return nil
}

func snapshotDatabaseSettingsFiles(configPath string) ([]cacheSettingsFileSnapshot, error) {
	layers, err := configurationWriteLayers(configPath)
	if err != nil {
		return nil, err
	}
	paths := append([]string(nil), layers...)
	paths = append(paths, filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	seen := make(map[string]struct{}, len(paths))
	snapshots := make([]cacheSettingsFileSnapshot, 0, len(paths))
	for _, path := range paths {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			snapshots = append(snapshots, cacheSettingsFileSnapshot{path: path})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read database settings source %s: %w", filepath.Base(path), err)
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect database settings source %s: %w", filepath.Base(path), err)
		}
		snapshots = append(snapshots, cacheSettingsFileSnapshot{path: path, data: data, mode: info.Mode().Perm(), exists: true})
	}
	return snapshots, nil
}
