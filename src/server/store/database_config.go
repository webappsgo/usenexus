package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/webappsgo/usenexus/src/config"
)

var libSQLUnknownOptionWarning sync.Once
var libSQLDatabaseCAWarning sync.Once

// DatabaseConnection converts the saved database settings to the driver's DSN.
func DatabaseConnection(ctx context.Context, database config.DatabaseConfig, configDir, dataDir string) (string, string, error) {
	raw := strings.TrimSpace(database.URL)
	if raw == "" {
		raw = strings.TrimSpace(database.DSN)
	}
	if raw != "" {
		driver, dsn, err := databaseConnectionString(ctx, database.Driver, raw)
		if err != nil {
			return driver, dsn, err
		}
		if driver == "libsql" {
			dsn = addLibSQLToken(dsn, database.Token)
		}
		if driver != "sqlite" || dsn == "" || dsn == ":memory:" || filepath.IsAbs(dsn) {
			return driver, dsn, err
		}
		return driver, filepath.Join(dataDir, dsn), nil
	}
	driver, dsn, err := databaseConnectionFields(database, dataDir)
	if err != nil {
		return driver, dsn, err
	}
	if driver == "mysql" {
		dsn, err = mysqlTLSFileOptions(dsn, database, configDir)
		return driver, dsn, err
	}
	if driver == "sqlserver" {
		dsn, err = sqlServerTLSFileOptions(dsn, database, configDir)
		return driver, dsn, err
	}
	if driver == "libsql" {
		if database.SSLCA != "" {
			libSQLDatabaseCAWarning.Do(func() {
				slog.Warn("ignoring unsupported database setting", "key", "server.database.ssl_ca")
			})
		}
		if database.SSLCert != "" || database.SSLKey != "" {
			return driver, "", errors.New("server.database.ssl_cert and server.database.ssl_key are not supported by libSQL")
		}
		return driver, dsn, nil
	}
	if driver != "pgx" {
		if hasDatabaseTLSFiles(database) {
			return driver, "", errors.New("database TLS files are not supported by this driver")
		}
		return driver, dsn, nil
	}
	dsn, err = postgresTLSFileOptions(dsn, database, configDir)
	return driver, dsn, err
}

func hasDatabaseTLSFiles(database config.DatabaseConfig) bool {
	return database.SSLCA != "" || database.SSLCert != "" || database.SSLKey != ""
}

func postgresTLSFileOptions(dsn string, database config.DatabaseConfig, configDir string) (string, error) {
	ca, err := resolveDatabaseTLSFile(configDir, database.SSLCA, "server.database.ssl_ca")
	if err != nil {
		return "", err
	}
	cert, err := resolveDatabaseTLSFile(configDir, database.SSLCert, "server.database.ssl_cert")
	if err != nil {
		return "", err
	}
	key, err := resolveDatabaseTLSFile(configDir, database.SSLKey, "server.database.ssl_key")
	if err != nil {
		return "", err
	}
	if (cert == "") != (key == "") {
		return "", errors.New("server.database.ssl_cert and server.database.ssl_key must be configured together")
	}
	mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
	if mode != "" {
		mode, err = postgresSSLMode(mode)
		if err != nil {
			return "", err
		}
	}
	if mode == "disable" && ca != "" {
		return "", errors.New("server.database.ssl_ca cannot be used with sslmode disable")
	}
	if mode == "" && ca != "" {
		mode = "verify-full"
	} else if mode == "" && cert != "" {
		mode = "require"
	}
	for _, option := range []struct{ name, value string }{{"sslmode", mode}, {"sslrootcert", ca}, {"sslcert", cert}, {"sslkey", key}} {
		name, value := option.name, option.value
		if value != "" && !strings.Contains(dsn, name+"=") {
			dsn += " " + name + "=" + quoteLibPQ(value)
		}
	}
	return strings.TrimSpace(dsn), nil
}

func mysqlTLSFileOptions(dsn string, database config.DatabaseConfig, configDir string) (string, error) {
	if !hasDatabaseTLSFiles(database) {
		return dsn, nil
	}
	ca, err := resolveDatabaseTLSFile(configDir, database.SSLCA, "server.database.ssl_ca")
	if err != nil {
		return "", err
	}
	cert, err := resolveDatabaseTLSFile(configDir, database.SSLCert, "server.database.ssl_cert")
	if err != nil {
		return "", err
	}
	key, err := resolveDatabaseTLSFile(configDir, database.SSLKey, "server.database.ssl_key")
	if err != nil {
		return "", err
	}
	if (cert == "") != (key == "") {
		return "", errors.New("server.database.ssl_cert and server.database.ssl_key must be configured together")
	}
	mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
	if mode != "" {
		mode, err = postgresSSLMode(mode)
		if err != nil {
			return "", err
		}
	}
	if mode == "disable" {
		return "", errors.New("database TLS files cannot be used with sslmode disable")
	}
	if mode == "" && ca != "" {
		mode = "verify-full"
	} else if mode == "" && cert != "" {
		mode = "require"
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if mode == "require" || mode == "prefer" {
		tlsConfig.InsecureSkipVerify = true
	}
	if ca != "" {
		certificate, err := os.ReadFile(ca)
		if err != nil {
			return "", fmt.Errorf("read server.database.ssl_ca: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(certificate) {
			return "", errors.New("server.database.ssl_ca contains no valid PEM certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if cert != "" {
		clientCertificate, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return "", errors.New("server.database.ssl_cert and server.database.ssl_key are invalid")
		}
		tlsConfig.Certificates = []tls.Certificate{clientCertificate}
	}
	keyBytes := sha256.Sum256([]byte(strings.Join([]string{mode, ca, cert, key}, "\x00")))
	name := "usenexus-" + hex.EncodeToString(keyBytes[:12])
	if err := mysql.RegisterTLSConfig(name, tlsConfig); err != nil {
		return "", fmt.Errorf("register database TLS settings: %w", err)
	}
	configuration, err := mysql.ParseDSN(dsn)
	if err != nil {
		return "", fmt.Errorf("parse MySQL database settings: %w", err)
	}
	configuration.TLSConfig = name
	configuration.AllowFallbackToPlaintext = mode == "prefer"
	return configuration.FormatDSN(), nil
}

func sqlServerTLSFileOptions(dsn string, database config.DatabaseConfig, configDir string) (string, error) {
	if !hasDatabaseTLSFiles(database) {
		return dsn, nil
	}
	ca, err := resolveDatabaseTLSFile(configDir, database.SSLCA, "server.database.ssl_ca")
	if err != nil {
		return "", err
	}
	cert, err := resolveDatabaseTLSFile(configDir, database.SSLCert, "server.database.ssl_cert")
	if err != nil {
		return "", err
	}
	key, err := resolveDatabaseTLSFile(configDir, database.SSLKey, "server.database.ssl_key")
	if err != nil {
		return "", err
	}
	if (cert == "") != (key == "") {
		return "", errors.New("server.database.ssl_cert and server.database.ssl_key must be configured together")
	}
	mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
	if mode != "" {
		mode, err = postgresSSLMode(mode)
		if err != nil {
			return "", err
		}
	}
	if mode == "disable" {
		return "", errors.New("database TLS files cannot be used with sslmode disable")
	}
	if mode == "" && ca != "" {
		mode = "verify-full"
	} else if mode == "" && cert != "" {
		mode = "require"
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", errors.New("server.database settings produced an invalid SQL Server URL")
	}
	query := parsed.Query()
	if ca != "" && query.Get("certificate") == "" {
		query.Set("certificate", ca)
	}
	if query.Get("encrypt") == "" {
		switch mode {
		case "prefer":
			query.Set("encrypt", "optional")
		case "require", "verify-full", "verify-ca":
			query.Set("encrypt", "true")
		}
	}
	if query.Get("trustservercertificate") == "" {
		switch mode {
		case "require", "prefer":
			query.Set("trustservercertificate", "true")
		case "verify-full", "verify-ca":
			query.Set("trustservercertificate", "false")
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func resolveDatabaseTLSFile(configDir, name, setting string) (string, error) {
	if name == "" {
		return "", nil
	}
	if configDir == "" || !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return "", fmt.Errorf("%s must name a file inside config_dir/ssl", setting)
	}
	root := filepath.Join(configDir, "ssl")
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve %s directory: %w", setting, err)
	}
	path := filepath.Join(root, name)
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve %s file: %w", setting, err)
	}
	relative, err := filepath.Rel(realRoot, realPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s resolves outside config_dir/ssl", setting)
	}
	info, err := os.Stat(realPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must resolve to a regular file", setting)
	}
	if runtime.GOOS != "windows" && setting == "server.database.ssl_key" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("server.database.ssl_key must not be accessible to group or other users")
	}
	return realPath, nil
}

func addLibSQLToken(rawURL, token string) string {
	if token == "" {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	query := parsed.Query()
	if query.Get("authToken") == "" {
		query.Set("authToken", token)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func databaseConnectionString(ctx context.Context, configuredDriver, raw string) (string, string, error) {
	raw = normalizeDatabaseURLUserInfo(raw)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "jdbc:") {
		return "", "", errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
	}

	if driver, dsn, ok, err := databaseNativeString(configuredDriver, raw); ok || err != nil {
		return driver, dsn, err
	}

	if !strings.Contains(raw, "://") && !strings.HasPrefix(lower, "file:") {
		driver := normalizeDriver(configuredDriver)
		if driver == "" || driver == "sqlite" {
			return "sqlite", raw, nil
		}
		return "", "", errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
	}
	driver := driverFromURL("", raw)
	switch driver {
	case "sqlite":
		if parsed.RawQuery != "" || parsed.ForceQuery || parsed.User != nil || parsed.Host != "" {
			return "", "", errors.New("server.database.url SQLite paths cannot contain credentials, a host, or query options")
		}
		path := parsed.Path
		if path == "" {
			path = parsed.Opaque
		}
		if path == "" {
			return "", "", errors.New("server.database.url must contain a SQLite path")
		}
		return "sqlite", path, nil
	case "pgx", "mysql", "sqlserver":
		if parsed.Hostname() == "" {
			return "", "", errors.New("server.database.url requires a database host")
		}
		if driver == "mysql" && strings.Trim(parsed.Path, "/") == "" {
			return "", "", errors.New("server.database.url MySQL connections require a database name")
		}
		if driver == "mysql" {
			dsn, err := mysqlDSNFromURL(raw)
			if err != nil {
				return "", "", errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
			}
			return driver, dsn, nil
		}
		if driver == "sqlserver" && strings.HasPrefix(lower, "mssql://") {
			raw = "sqlserver://" + raw[len("mssql://"):]
		}
		if driver == "pgx" {
			dsn, err := normalizePostgresURL(raw)
			if err != nil {
				return "", "", err
			}
			return driver, dsn, nil
		}
		return driver, raw, nil
	case "libsql":
		if parsed.Hostname() == "" {
			return "", "", errors.New("server.database.url requires a libSQL host")
		}
		if parsed.Scheme == "http" || parsed.Scheme == "https" {
			if err := validatePrivateLibSQLHost(ctx, parsed.Hostname()); err != nil {
				return "", "", err
			}
		}
		return driver, normalizeLibSQLURL(parsed), nil
	default:
		return "", "", errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
	}
}

func normalizeDatabaseURLUserInfo(raw string) string {
	parsed, parseErr := url.Parse(raw)
	if parseErr == nil && parsed.Host != "" && !strings.Contains(parsed.Host, "@") {
		return raw
	}
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	userinfoStart := schemeEnd + 3
	for at := len(raw) - 1; at >= userinfoStart; at-- {
		if raw[at] != '@' {
			continue
		}
		hostEnd := at + 1
		for hostEnd < len(raw) && !strings.ContainsRune("/?#", rune(raw[hostEnd])) {
			hostEnd++
		}
		hostText := raw[at+1 : hostEnd]
		parsedHost, err := url.Parse("connection://" + hostText)
		if err != nil || parsedHost.Hostname() == "" || parsedHost.User != nil {
			continue
		}
		if port := parsedHost.Port(); port != "" {
			if _, err := strconv.Atoi(port); err != nil {
				continue
			}
		}
		username, password, hasPassword := strings.Cut(raw[userinfoStart:at], ":")
		username = decodeDatabaseURLComponent(username)
		var user *url.Userinfo
		if hasPassword {
			user = url.UserPassword(username, decodeDatabaseURLComponent(password))
		} else {
			user = url.User(username)
		}
		return raw[:userinfoStart] + user.String() + "@" + raw[at+1:]
	}
	return raw
}

func decodeDatabaseURLComponent(value string) string {
	var escaped strings.Builder
	escaped.Grow(len(value))
	for index := 0; index < len(value); index++ {
		if value[index] != '%' {
			escaped.WriteByte(value[index])
			continue
		}
		if index+2 < len(value) && isURLHex(value[index+1]) && isURLHex(value[index+2]) {
			escaped.WriteString(value[index : index+3])
			index += 2
			continue
		}
		escaped.WriteString("%25")
	}
	decoded, err := url.PathUnescape(escaped.String())
	if err != nil {
		return value
	}
	return decoded
}

func isURLHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func databaseNativeString(configuredDriver, raw string) (string, string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "://") || strings.HasPrefix(lower, "file:") {
		return "", "", false, nil
	}
	if strings.HasPrefix(lower, "host=") {
		return "pgx", trimmed, true, nil
	}
	if strings.HasPrefix(lower, "server=") || strings.HasPrefix(lower, "data source=") {
		dsn, err := sqlServerADOToURL(trimmed)
		if err != nil {
			return "", "", true, err
		}
		return "sqlserver", dsn, true, nil
	}
	if strings.Contains(trimmed, "=") || strings.Contains(trimmed, ";") {
		return "", "", true, errors.New("server.database.url is not accepted; use the URL form or the driver's native form")
	}
	return "", "", false, nil
}

func databaseConnectionFields(database config.DatabaseConfig, dataDir string) (string, string, error) {
	driver := normalizeDriver(database.Driver)
	host := strings.TrimSpace(database.Host)
	if driver == "" && host == "" && database.Name == "" && database.Username == "" && database.Password == "" && database.Token == "" && database.Port == 0 && database.SSLMode == "" && !hasDatabaseTLSFiles(database) {
		driver = "sqlite"
	}
	if host != "" && isSQLiteHost(host) {
		driver = "sqlite"
	}
	if driver == "" || driver == "sqlite" && host != "" && !isSQLiteHost(host) {
		return "", "", errors.New("server.database.driver is required for a network host; set DB_TYPE")
	}
	switch driver {
	case "sqlite":
		if database.Port != 0 || database.Name != "" || database.Username != "" || database.Password != "" || database.Token != "" || database.SSLMode != "" || hasDatabaseTLSFiles(database) {
			return "", "", errors.New("server.database.driver is required for non-SQLite connection fields")
		}
		if host == "" {
			return "sqlite", "", nil
		}
		path := sqliteConfigPath(host)
		if !filepath.IsAbs(path) {
			path = filepath.Join(dataDir, path)
		}
		return "sqlite", filepath.Clean(path), nil
	case "pgx":
		return postgresDSN(database, host)
	case "mysql":
		return mysqlDSN(database, host)
	case "sqlserver":
		return sqlServerDSN(database, host)
	case "libsql":
		return libSQLDSN(database, host)
	default:
		return "", "", errors.New("server.database.driver is not supported by the application schema")
	}
}

func isSQLiteHost(host string) bool {
	lower := strings.ToLower(host)
	return strings.HasPrefix(lower, "file:") || filepath.IsAbs(host)
}

func sqliteConfigPath(host string) string {
	if strings.HasPrefix(strings.ToLower(host), "file:") {
		if parsed, err := url.Parse(host); err == nil {
			if parsed.Path != "" {
				return parsed.Path
			}
			return parsed.Opaque
		}
	}
	return host
}

func postgresDSN(database config.DatabaseConfig, host string) (string, string, error) {
	if host == "" {
		return "", "", errors.New("server.database.host is required for PostgreSQL")
	}
	port, err := databasePort(database.Port, 5432)
	if err != nil {
		return "", "", errors.New("server.database.port must be between 1 and 65535")
	}
	settings := []struct{ key, value string }{{"host", host}}
	if strings.HasPrefix(strings.ToLower(host), "unix://") {
		parsed, parseErr := url.Parse(host)
		if parseErr != nil || parsed.Path == "" || parsed.Host != "" || parsed.RawQuery != "" {
			return "", "", errors.New("server.database.host is not a valid PostgreSQL Unix socket directory")
		}
		settings[0].value = parsed.Path
	}
	settings = append(settings, struct{ key, value string }{"port", strconv.Itoa(port)})
	if database.Name != "" {
		settings = append(settings, struct{ key, value string }{"dbname", database.Name})
	}
	if database.Username != "" {
		settings = append(settings, struct{ key, value string }{"user", database.Username})
	}
	if database.Password != "" {
		settings = append(settings, struct{ key, value string }{"password", database.Password})
	}
	if database.SSLMode != "" {
		mode, modeErr := postgresSSLMode(database.SSLMode)
		if modeErr != nil {
			return "", "", modeErr
		}
		settings = append(settings, struct{ key, value string }{"sslmode", mode})
	}
	var parts []string
	for _, setting := range settings {
		parts = append(parts, setting.key+"="+quoteLibPQ(setting.value))
	}
	return "pgx", strings.Join(parts, " "), nil
}

func mysqlDSN(database config.DatabaseConfig, host string) (string, string, error) {
	if host == "" {
		return "", "", errors.New("server.database.host is required for MySQL/MariaDB")
	}
	configuration := mysql.NewConfig()
	configuration.User = database.Username
	configuration.Passwd = database.Password
	configuration.DBName = database.Name
	configuration.ParseTime = true
	configuration.Params = map[string]string{"charset": "utf8mb4", "collation": "utf8mb4_unicode_ci"}
	if strings.HasPrefix(strings.ToLower(host), "unix://") {
		parsed, err := url.Parse(host)
		if err != nil || parsed.Path == "" || parsed.Host != "" || parsed.RawQuery != "" {
			return "", "", errors.New("server.database.host is not a valid MySQL Unix socket")
		}
		configuration.Net = "unix"
		configuration.Addr = parsed.Path
	} else {
		port, err := databasePort(database.Port, 3306)
		if err != nil {
			return "", "", errors.New("server.database.port must be between 1 and 65535")
		}
		configuration.Net = "tcp"
		configuration.Addr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if database.SSLMode != "" {
		tlsConfig, err := mysqlTLSConfig(database.SSLMode)
		if err != nil {
			return "", "", err
		}
		configuration.TLSConfig = tlsConfig
	}
	return "mysql", configuration.FormatDSN(), nil
}

func sqlServerDSN(database config.DatabaseConfig, host string) (string, string, error) {
	if host == "" {
		return "", "", errors.New("server.database.host is required for SQL Server")
	}
	port, err := databasePort(database.Port, 1433)
	if err != nil {
		return "", "", errors.New("server.database.port must be between 1 and 65535")
	}
	query := make(url.Values)
	if database.Name != "" {
		query.Set("database", database.Name)
	}
	if database.SSLMode != "" {
		switch strings.ToLower(strings.TrimSpace(database.SSLMode)) {
		case "disable":
			query.Set("encrypt", "disable")
		case "prefer":
			query.Set("encrypt", "optional")
		case "require":
			query.Set("encrypt", "true")
			query.Set("trustservercertificate", "true")
		case "verify-full", "verify-ca":
			query.Set("encrypt", "true")
			query.Set("trustservercertificate", "false")
		default:
			return "", "", errors.New("server.database.sslmode must be disable, prefer, require, or verify-full")
		}
	}
	connectionURL := url.URL{Scheme: "sqlserver", Host: net.JoinHostPort(host, strconv.Itoa(port)), RawQuery: query.Encode()}
	if database.Username != "" || database.Password != "" {
		connectionURL.User = url.UserPassword(database.Username, database.Password)
	}
	return "sqlserver", connectionURL.String(), nil
}

func libSQLDSN(database config.DatabaseConfig, host string) (string, string, error) {
	if host == "" {
		return "", "", errors.New("server.database.host is required for libSQL")
	}
	if strings.HasPrefix(strings.ToLower(host), "unix://") {
		return "", "", errors.New("server.database.host cannot be a Unix socket for libSQL")
	}
	connectionURL := url.URL{Scheme: "libsql", Host: host}
	query := connectionURL.Query()
	if database.Token != "" {
		query.Set("authToken", database.Token)
	}
	connectionURL.RawQuery = query.Encode()
	return "libsql", connectionURL.String(), nil
}

func databasePort(port, fallback int) (int, error) {
	if port == 0 {
		return fallback, nil
	}
	if port < 1 || port > 65535 {
		return 0, errors.New("invalid port")
	}
	return port, nil
}

func quoteLibPQ(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `'`, `\'`)
	return `'` + value + `'`
}

func postgresSSLMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "disable", "prefer", "require", "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(mode)), nil
	case "allow":
		return "prefer", nil
	default:
		return "", errors.New("server.database.sslmode is not supported")
	}
}

func mysqlTLSConfig(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "disable":
		return "false", nil
	case "prefer":
		return "preferred", nil
	case "require":
		return "skip-verify", nil
	case "verify-full", "verify-ca":
		return "true", nil
	default:
		return "", errors.New("server.database.sslmode must be disable, prefer, require, or verify-full")
	}
}

func normalizePostgresURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("server.database.url is not an accepted PostgreSQL URL")
	}
	query := parsed.Query()
	if mode := query.Get("sslmode"); mode != "" {
		normalized, modeErr := postgresSSLMode(mode)
		if modeErr != nil {
			return "", modeErr
		}
		query.Set("sslmode", normalized)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func normalizeLibSQLURL(parsed *url.URL) string {
	query := parsed.Query()
	var token string
	var unknownOptions []string
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			if token == "" && len(values) > 0 {
				token = values[0]
			}
		default:
			unknownOptions = append(unknownOptions, key)
		}
		query.Del(key)
	}
	if len(unknownOptions) > 0 {
		sort.Strings(unknownOptions)
		libSQLUnknownOptionWarning.Do(func() {
			slog.Warn("ignoring unsupported libSQL URL options", "options", unknownOptions)
		})
	}
	if token != "" {
		query.Set("authToken", token)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func validatePrivateLibSQLHost(ctx context.Context, host string) error {
	if address, err := netip.ParseAddr(host); err == nil {
		if privateServiceAddress(address) {
			return nil
		}
		return errors.New("http and https libSQL URLs require a loopback or private-network host")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("http and https libSQL hosts must resolve to loopback or private-network addresses")
	}
	for _, address := range addresses {
		parsed, ok := netip.AddrFromSlice(address.IP)
		if !ok || !privateServiceAddress(parsed) {
			return errors.New("http and https libSQL URLs require a loopback or private-network host")
		}
	}
	return nil
}

func privateServiceAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate()
}

func sqlServerADOToURL(value string) (string, error) {
	pairs, err := parseADOConnectionPairs(value)
	if err != nil {
		return "", errors.New("server.database.url is not an accepted SQL Server connection string")
	}
	var host, databaseName, username, password string
	query := make(url.Values)
	for key, item := range pairs {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "server", "data source", "address", "addr", "network address":
			host = item
		case "database", "initial catalog":
			databaseName = item
		case "user id", "uid", "user", "userid":
			username = item
		case "password", "pwd":
			password = item
		case "encrypt":
			if strings.EqualFold(item, "true") {
				query.Set("encrypt", "true")
			} else if strings.EqualFold(item, "false") {
				query.Set("encrypt", "disable")
			} else {
				return "", errors.New("server.database.url is not an accepted SQL Server connection string")
			}
		case "trustservercertificate":
			if strings.EqualFold(item, "true") {
				query.Set("trustservercertificate", "true")
			} else if strings.EqualFold(item, "false") {
				query.Set("trustservercertificate", "false")
			} else {
				return "", errors.New("server.database.url is not an accepted SQL Server connection string")
			}
		case "connect timeout", "connection timeout":
			query.Set("connection timeout", item)
		}
	}
	if host == "" {
		return "", errors.New("server.database.url is not an accepted SQL Server connection string")
	}
	if databaseName != "" {
		query.Set("database", databaseName)
	}
	if query.Get("encrypt") == "true" || query.Get("trustservercertificate") != "" {
		query.Set("encrypt", "true")
		if query.Get("trustservercertificate") == "" {
			query.Set("trustservercertificate", "true")
		}
	}
	if query.Get("trustservercertificate") == "true" && query.Get("encrypt") == "disable" {
		return "", errors.New("server.database.url has conflicting SQL Server TLS options")
	}
	parsedHost, port, hasPort := splitSQLServerHostPort(host)
	if parsedHost == "" {
		return "", errors.New("server.database.url is not an accepted SQL Server connection string")
	}
	if hasPort {
		parsedHost = net.JoinHostPort(parsedHost, port)
	}
	connectionURL := url.URL{Scheme: "sqlserver", Host: parsedHost, RawQuery: query.Encode()}
	if username != "" || password != "" {
		connectionURL.User = url.UserPassword(username, password)
	}
	return connectionURL.String(), nil
}

func parseADOConnectionPairs(value string) (map[string]string, error) {
	pairs := make(map[string]string)
	var segments []string
	var current strings.Builder
	braced := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch character {
		case '{':
			if braced {
				return nil, errors.New("invalid braced ADO.NET value")
			}
			braced = true
			current.WriteByte(character)
		case '}':
			if !braced {
				return nil, errors.New("invalid braced ADO.NET value")
			}
			braced = false
			current.WriteByte(character)
		case ';':
			if braced {
				current.WriteByte(character)
			} else {
				segments = append(segments, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(character)
		}
	}
	if braced {
		return nil, errors.New("unterminated braced ADO.NET value")
	}
	segments = append(segments, current.String())
	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		key, item, ok := strings.Cut(segment, "=")
		if !ok {
			return nil, errors.New("invalid ADO.NET key-value pair")
		}
		key = strings.TrimSpace(key)
		item = strings.TrimSpace(item)
		if key == "" {
			return nil, errors.New("empty ADO.NET key")
		}
		if strings.HasPrefix(item, "{") {
			if !strings.HasSuffix(item, "}") {
				return nil, errors.New("invalid braced ADO.NET value")
			}
			item = strings.ReplaceAll(item[1:len(item)-1], "}}", "}")
		} else if strings.ContainsAny(item, "{}") {
			return nil, errors.New("invalid braced ADO.NET value")
		}
		pairs[key] = item
	}
	return pairs, nil
}

func splitSQLServerHostPort(value string) (string, string, bool) {
	if strings.HasPrefix(value, "[") {
		if host, port, err := net.SplitHostPort(value); err == nil {
			return host, port, true
		}
		return strings.Trim(value, "[]"), "", false
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		return host, port, true
	}
	if index := strings.LastIndex(value, ","); index > 0 {
		port := strings.TrimSpace(value[index+1:])
		if _, err := strconv.Atoi(port); err == nil {
			return strings.TrimSpace(value[:index]), port, true
		}
	}
	return value, "", false
}

func errorForDatabaseSettings(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("database connection settings rejected: %w", err)
}
