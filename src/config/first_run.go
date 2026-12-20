package config

import (
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var nativeCredentialPattern = regexp.MustCompile(`(?i)(?:^|[;\s])(?:password|pwd|token|authtoken|auth_token|jwt)\s*=\s*[^;\s]+`)

func seedFirstRunEnvironment(configDir string, document *yaml.Node) error {
	root := document.Content[0]
	server := ensureYAMLMapValue(root, "server")
	branding := ensureYAMLMapValue(server, "branding")
	if value := os.Getenv("APPLICATION_NAME"); value != "" {
		setYAMLScalar(branding, "title", value, "!!str")
	}
	if value := os.Getenv("APPLICATION_TAGLINE"); value != "" {
		setYAMLScalar(branding, "tagline", value, "!!str")
	}
	if value := os.Getenv("I2P_ENABLED"); value != "" {
		if enabled, err := ParseBool(value, false); err == nil {
			settings := ensureYAMLMapValue(server, "i2p")
			setYAMLScalar(settings, "enabled", strconv.FormatBool(enabled), "!!bool")
		}
	}
	seedSMTPEnvironment(root)

	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretDocument, secretErr := readFirstRunSecrets(secretsPath)
	if secretErr != nil {
		return secretErr
	}
	hasSecretChanges := false
	if password := os.Getenv("SMTP_PASSWORD"); password != "" {
		if yamlPathValue(secretDocument, "notify", "email", "smtp_password") == "" && yamlPathValue(secretDocument, "server", "notifications", "email", "smtp", "password") == "" {
			secretEmail := ensureYAMLMapValue(ensureYAMLMapValue(secretDocument.Content[0], "notify"), "email")
			setYAMLScalar(secretEmail, "smtp_password", password, "!!str")
			hasSecretChanges = true
		}
	}
	if err := seedDatabaseEnvironment(document, secretDocument, &hasSecretChanges); err != nil {
		return err
	}
	if err := seedCacheEnvironment(document, server, secretDocument, &hasSecretChanges); err != nil {
		return err
	}
	if hasSecretChanges {
		if err := saveYAMLConfig(secretsPath, secretDocument); err != nil {
			return err
		}
		if err := os.Chmod(secretsPath, 0600); err != nil {
			return err
		}
	}
	return nil
}

func seedDatabaseEnvironment(document, secrets *yaml.Node, hasSecretChanges *bool) error {
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	database := firstRunDatabaseNode(document, true)
	secretDatabase := firstRunDatabaseNode(secrets, false)
	if databaseURL != "" {
		if yamlMapNode(secretDatabase, "url") == nil && yamlMapNode(database, "url") == nil {
			databaseURL, driver := normalizeInitDatabaseURL(databaseURL, secrets, hasSecretChanges)
			if driver != "" {
				setYAMLScalar(database, "driver", driver, "!!str")
			}
			if connectionStringHasCredential(databaseURL) {
				setYAMLScalar(firstRunDatabaseNode(secrets, true), "url", databaseURL, "!!str")
				*hasSecretChanges = true
			} else {
				setYAMLScalar(database, "url", databaseURL, "!!str")
			}
		}
		return nil
	}
	if yamlMapNode(secretDatabase, "url") != nil || yamlMapNode(database, "url") != nil {
		return nil
	}

	typeSetting := os.Getenv("DB_TYPE")
	deprecatedType := os.Getenv("DATABASE_DRIVER")
	if typeSetting == "" {
		typeSetting = deprecatedType
	}
	if normalized := normalizeDatabaseDriver(typeSetting); normalized != "" {
		setYAMLScalar(database, "driver", normalized, "!!str")
	}
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if host != "" && isSQLiteDatabasePath(host) {
		setYAMLScalar(database, "driver", "sqlite", "!!str")
		setYAMLScalar(database, "url", normalizeSQLiteDatabasePath(host), "!!str")
	} else {
		if host != "" {
			setYAMLScalar(database, "host", host, "!!str")
		}
		for _, setting := range []struct {
			name string
			key  string
		}{{"DB_NAME", "name"}, {"DB_USER", "username"}} {
			if value := os.Getenv(setting.name); value != "" {
				setYAMLScalar(database, setting.key, value, "!!str")
			}
		}
		if value := os.Getenv("DB_PORT"); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				slog.Warn("invalid DB_PORT; using the driver's default")
			} else {
				setYAMLScalar(database, "port", strconv.Itoa(port), "!!int")
			}
		}
	}
	for _, setting := range []struct {
		name string
		key  string
	}{{"DB_PASSWORD", "password"}, {"DB_TOKEN", "token"}} {
		if value := os.Getenv(setting.name); value != "" {
			secretDatabase := firstRunDatabaseNode(secrets, true)
			if yamlMapNode(secretDatabase, setting.key) == nil {
				setYAMLScalar(secretDatabase, setting.key, value, "!!str")
				*hasSecretChanges = true
			}
		}
	}
	if typeSetting != "" && normalizeDatabaseDriver(typeSetting) == "" {
		slog.Warn("invalid DB_TYPE; using the configured driver", "allowed", "sqlite, postgres, mysql, mssql, libsql")
	}
	if typeSetting != "" && deprecatedType != "" && normalizeDatabaseDriver(typeSetting) != normalizeDatabaseDriver(deprecatedType) {
		slog.Warn("DB_TYPE differs from deprecated DATABASE_DRIVER; using DB_TYPE")
	}
	return nil
}

func firstRunDatabaseNode(document *yaml.Node, create bool) *yaml.Node {
	if document == nil || document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	if database := yamlMapNode(root, "db"); database != nil {
		return database
	}
	if database := yamlMapNode(yamlMapNode(root, "server"), "database"); database != nil {
		return database
	}
	if !create {
		return nil
	}
	return ensureYAMLMapValue(root, "db")
}

func seedCacheEnvironment(document, server, secrets *yaml.Node, hasSecretChanges *bool) error {
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	cache := ensureYAMLMapValue(server, "cache")
	if cacheURL != "" {
		if yamlPathValue(secrets, "server", "cache", "url") == "" && yamlPathValue(document, "server", "cache", "url") == "" {
			if cacheType := cacheTypeForURL(cacheURL); cacheType != "" {
				setYAMLScalar(cache, "type", cacheType, "!!str")
			}
			if connectionStringHasCredential(cacheURL) {
				secretCache := ensureYAMLMapValue(ensureYAMLMapValue(secrets.Content[0], "server"), "cache")
				setYAMLScalar(secretCache, "url", cacheURL, "!!str")
				*hasSecretChanges = true
			} else {
				setYAMLScalar(cache, "url", cacheURL, "!!str")
			}
		}
		return nil
	}
	if yamlPathValue(secrets, "server", "cache", "url") != "" || yamlPathValue(document, "server", "cache", "url") != "" {
		return nil
	}
	cacheType := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	if cacheType == "" && os.Getenv("CACHE_HOST") != "" {
		cacheType = "valkey"
	}
	if cacheType != "" && cacheType != "valkey" && cacheType != "redis" && cacheType != "memory" && cacheType != "none" {
		slog.Warn("invalid CACHE_TYPE; using the built-in cache type", "allowed", "valkey, redis, memory, none")
		cacheType = ""
	}
	if cacheType != "" {
		setYAMLScalar(cache, "type", cacheType, "!!str")
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_HOST")); value != "" {
		setYAMLScalar(cache, "host", value, "!!str")
	}
	for _, setting := range []struct {
		name string
		key  string
	}{{"CACHE_USER", "username"}} {
		if value := os.Getenv(setting.name); value != "" {
			setYAMLScalar(cache, setting.key, value, "!!str")
		}
	}
	if value := os.Getenv("CACHE_PORT"); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			slog.Warn("invalid CACHE_PORT; using 6379")
		} else {
			setYAMLScalar(cache, "port", strconv.Itoa(port), "!!int")
		}
	} else if cacheType == "valkey" || cacheType == "redis" {
		setYAMLScalar(cache, "port", "6379", "!!int")
	}
	if value := os.Getenv("CACHE_DB"); value != "" {
		database, err := strconv.Atoi(value)
		if err != nil || database < 0 {
			slog.Warn("invalid CACHE_DB; using 0")
		} else {
			setYAMLScalar(cache, "db", strconv.Itoa(database), "!!int")
		}
	} else if cacheType == "valkey" || cacheType == "redis" {
		setYAMLScalar(cache, "db", "0", "!!int")
	}
	if value := os.Getenv("CACHE_PASSWORD"); value != "" {
		secretCache := ensureYAMLMapValue(ensureYAMLMapValue(secrets.Content[0], "server"), "cache")
		if yamlMapNode(secretCache, "password") == nil {
			setYAMLScalar(secretCache, "password", value, "!!str")
			*hasSecretChanges = true
		}
	}
	return nil
}

func normalizeDatabaseDriver(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "postgres", "pgsql", "postgresql", "pgx":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "sqlserver"
	case "libsql", "turso":
		return "libsql"
	default:
		return ""
	}
}

func databaseDriverForConnectionString(value string) string {
	if parsed, err := url.Parse(value); err == nil {
		if driver := databaseDriverForScheme(parsed.Scheme); driver != "" {
			return driver
		}
	}
	trimmed := strings.ToLower(strings.TrimSpace(value))
	switch {
	case strings.HasPrefix(trimmed, "host="):
		return "pgx"
	case strings.HasPrefix(trimmed, "server="):
		return "sqlserver"
	default:
		return ""
	}
}

func normalizeInitDatabaseURL(value string, secrets *yaml.Node, hasSecretChanges *bool) (string, string) {
	driver := databaseDriverForConnectionString(value)
	if driver != "libsql" {
		return value, driver
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return value, driver
	}
	query := parsed.Query()
	var token string
	var ignored []string
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			if token == "" && len(values) > 0 {
				token = values[0]
			}
		default:
			ignored = append(ignored, key)
		}
	}
	if token != "" {
		secretDatabase := firstRunDatabaseNode(secrets, true)
		if yamlMapNode(secretDatabase, "token") == nil {
			setYAMLScalar(secretDatabase, "token", token, "!!str")
			*hasSecretChanges = true
		} else {
			slog.Warn("libSQL URL token ignored because db.token is already set")
		}
	}
	if len(ignored) > 0 {
		slog.Warn("unsupported libSQL URL options removed", "keys", strings.Join(ignored, ","))
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	return parsed.String(), driver
}

func isSQLiteDatabasePath(value string) bool {
	return strings.HasPrefix(strings.ToLower(value), "file:") || filepath.IsAbs(value)
}

func normalizeSQLiteDatabasePath(value string) string {
	if parsed, err := url.Parse(value); err == nil && strings.EqualFold(parsed.Scheme, "file") {
		return parsed.Path
	}
	return value
}

func cacheTypeForURL(value string) string {
	if parsed, err := url.Parse(value); err == nil {
		switch strings.ToLower(parsed.Scheme) {
		case "valkey", "valkeys", "unix":
			return "valkey"
		case "redis", "rediss":
			return "redis"
		}
	}
	return ""
}

func connectionEnvironmentWarnings(cfg Config) []string {
	var warnings []string
	database := cfg.Server.Database
	databaseVariables := nonEmptyEnvironmentNames("DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN")
	if databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL")); databaseURL != "" {
		if databaseURL != database.URL {
			warnings = append(warnings, "DATABASE_URL differs from the saved connection; using db")
		}
		if len(databaseVariables) > 0 {
			warnings = append(warnings, "database environment variables ignored because DATABASE_URL is set: "+strings.Join(databaseVariables, ", "))
		}
	} else if len(databaseVariables) > 0 && database.URL != "" {
		warnings = append(warnings, "database environment variables ignored because db.url is set: "+strings.Join(databaseVariables, ", "))
	} else {
		var changed []string
		for _, setting := range []struct {
			name string
			want string
		}{
			{"DB_TYPE", database.Driver}, {"DATABASE_DRIVER", database.Driver}, {"DB_HOST", database.Host},
			{"DB_NAME", database.Name}, {"DB_USER", database.Username}, {"DB_PASSWORD", database.Password}, {"DB_TOKEN", database.Token},
		} {
			if value := os.Getenv(setting.name); value != "" {
				got := value
				if setting.name == "DB_TYPE" || setting.name == "DATABASE_DRIVER" {
					got = normalizeDatabaseDriver(value)
				}
				if got != setting.want {
					changed = append(changed, setting.name)
				}
			}
		}
		if value := os.Getenv("DB_PORT"); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port != database.Port {
				changed = append(changed, "DB_PORT")
			}
		}
		if host := strings.TrimSpace(os.Getenv("DB_HOST")); host != "" && isSQLiteDatabasePath(host) && normalizeSQLiteDatabasePath(host) == database.URL {
			changed = removeEnvironmentName(changed, "DB_HOST")
		}
		if databaseTypeURLConflict(os.Getenv("DB_TYPE"), os.Getenv("DATABASE_DRIVER")) {
			changed = append(changed, "DB_TYPE/DATABASE_DRIVER")
		}
		if len(changed) > 0 {
			warnings = append(warnings, "database init-only environment values differ from db and were ignored: "+strings.Join(uniqueStrings(changed), ", "))
		}
	}

	cache := cfg.Server.Cache
	cacheVariables := nonEmptyEnvironmentNames("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD")
	if cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL")); cacheURL != "" {
		if cacheURL != cache.URL {
			warnings = append(warnings, "CACHE_URL differs from the saved connection; using cache")
		}
		if len(cacheVariables) > 0 {
			warnings = append(warnings, "cache environment variables ignored because CACHE_URL is set: "+strings.Join(cacheVariables, ", "))
		}
	} else if len(cacheVariables) > 0 && cache.URL != "" {
		warnings = append(warnings, "cache environment variables ignored because cache.url is set: "+strings.Join(cacheVariables, ", "))
	} else {
		var changed []string
		for _, setting := range []struct {
			name string
			want string
		}{
			{"CACHE_TYPE", cache.Type}, {"CACHE_HOST", cache.Host}, {"CACHE_USER", cache.Username}, {"CACHE_PASSWORD", cache.Password},
		} {
			if value := os.Getenv(setting.name); value != "" && value != setting.want {
				changed = append(changed, setting.name)
			}
		}
		if value := os.Getenv("CACHE_PORT"); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port != cache.Port {
				changed = append(changed, "CACHE_PORT")
			}
		}
		if value := os.Getenv("CACHE_DB"); value != "" {
			database, err := strconv.Atoi(value)
			if err != nil || database != cache.DB {
				changed = append(changed, "CACHE_DB")
			}
		}
		if len(changed) > 0 {
			warnings = append(warnings, "cache init-only environment values differ from cache and were ignored: "+strings.Join(uniqueStrings(changed), ", "))
		}
	}
	return warnings
}

func removeEnvironmentName(values []string, name string) []string {
	result := values[:0]
	for _, value := range values {
		if value != name {
			result = append(result, value)
		}
	}
	return result
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := values[:0]
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func nonEmptyEnvironmentNames(names ...string) []string {
	var present []string
	for _, name := range names {
		if os.Getenv(name) != "" {
			present = append(present, name)
		}
	}
	return present
}

func databaseTypeURLConflict(primary, deprecated string) bool {
	primary, deprecated = strings.TrimSpace(primary), strings.TrimSpace(deprecated)
	return primary != "" && deprecated != "" && normalizeDatabaseDriver(primary) != normalizeDatabaseDriver(deprecated)
}

func seedSMTPEnvironment(root *yaml.Node) {
	email := ensureYAMLMapValue(ensureYAMLMapValue(root, "notify"), "email")
	if value := os.Getenv("SMTP_HOST"); value != "" {
		setYAMLScalar(email, "smtp_host", value, "!!str")
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port >= 1 && port <= 65535 {
			setYAMLScalar(email, "smtp_port", strconv.Itoa(port), "!!int")
		}
	}
	if value := os.Getenv("SMTP_USERNAME"); value != "" {
		setYAMLScalar(email, "smtp_username", value, "!!str")
	}
	if value := strings.ToLower(os.Getenv("SMTP_TLS")); value == "auto" || value == "starttls" || value == "tls" || value == "none" {
		setYAMLScalar(email, "smtp_tls", value, "!!str")
	}
	if value := os.Getenv("SMTP_FROM_NAME"); value != "" {
		setYAMLScalar(email, "from_name", value, "!!str")
	}
	if value := os.Getenv("SMTP_FROM_EMAIL"); value != "" {
		setYAMLScalar(email, "from_email", value, "!!str")
	}
}

func readFirstRunSecrets(path string) (*yaml.Node, error) {
	if err := secureExistingSecretsFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
	}
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("secrets configuration must contain a mapping")
	}
	return &document, nil
}

type firstRunConnectionSecrets struct {
	DatabaseURL      string
	DatabasePassword string
	DatabaseToken    string
	CacheURL         string
	CachePassword    string
}

func loadFirstRunConnectionSecrets(configPath string) (firstRunConnectionSecrets, error) {
	secretPath := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(secretPath); err != nil {
		return firstRunConnectionSecrets{}, err
	}
	data, err := os.ReadFile(secretPath)
	if errors.Is(err, os.ErrNotExist) {
		return firstRunConnectionSecrets{}, nil
	}
	if err != nil {
		return firstRunConnectionSecrets{}, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return firstRunConnectionSecrets{}, err
	}
	databasePath := []string{"db"}
	if yamlMapNode(document.Content[0], "db") == nil {
		databasePath = []string{"server", "database"}
	}
	return firstRunConnectionSecrets{
		DatabaseURL:      yamlPathValue(&document, append(databasePath, "url")...),
		DatabasePassword: yamlPathValue(&document, append(databasePath, "password")...),
		DatabaseToken:    yamlPathValue(&document, append(databasePath, "token")...),
		CacheURL:         yamlPathValue(&document, "server", "cache", "url"),
		CachePassword:    yamlPathValue(&document, "server", "cache", "password"),
	}, nil
}

func connectionStringHasCredential(value string) bool {
	if parsed, err := url.Parse(value); err == nil {
		if parsed.User != nil {
			if parsed.User.Username() != "" {
				return true
			}
			if password, present := parsed.User.Password(); present && password != "" {
				return true
			}
		}
		for key, values := range parsed.Query() {
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
				for _, credential := range values {
					if credential != "" {
						return true
					}
				}
			}
		}
	}
	return nativeCredentialPattern.MatchString(value)
}
