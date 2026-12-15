package store

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/webappsgo/usenexus/src/config"
)

func TestDatabaseConnectionUsesDriverSpecificSeparateSettings(t *testing.T) {
	tests := []struct {
		name   string
		config config.DatabaseConfig
		check  func(*testing.T, string, string)
	}{
		{
			name:   "default sqlite",
			config: config.DatabaseConfig{Driver: "sqlite"},
			check: func(t *testing.T, driver, dsn string) {
				if driver != "sqlite" || dsn != "" {
					t.Fatalf("connection = %q %q, want sqlite with default path", driver, dsn)
				}
			},
		},
		{
			name:   "sqlite path",
			config: config.DatabaseConfig{Driver: "sqlite", Host: "file:relative/server.db"},
			check: func(t *testing.T, driver, dsn string) {
				if driver != "sqlite" || !filepath.IsAbs(dsn) || !strings.HasSuffix(dsn, "/relative/server.db") {
					t.Fatalf("connection = %q %q, want absolute SQLite path", driver, dsn)
				}
			},
		},
		{
			name:   "postgres unix socket",
			config: config.DatabaseConfig{Driver: "pgx", Host: "unix:///run/postgresql", Name: "usenexus", Username: "reader", Password: "s p\\'a"},
			check: func(t *testing.T, driver, dsn string) {
				if driver != "pgx" || !strings.Contains(dsn, `host='/run/postgresql'`) || !strings.Contains(dsn, `port='5432'`) || !strings.Contains(dsn, `dbname='usenexus'`) {
					t.Fatalf("connection = %q %q", driver, dsn)
				}
				if !strings.Contains(dsn, `password='s p\\\'a'`) {
					t.Fatalf("password was not safely quoted in PostgreSQL DSN: %q", dsn)
				}
			},
		},
		{
			name:   "mysql tcp",
			config: config.DatabaseConfig{Driver: "mariadb", Host: "db.example.test", Name: "usenexus", Username: "reader", Password: "private", SSLMode: "require"},
			check: func(t *testing.T, driver, dsn string) {
				parsed, err := mysql.ParseDSN(dsn)
				if err != nil {
					t.Fatalf("parse MySQL DSN: %v", err)
				}
				if driver != "mysql" || parsed.Addr != "db.example.test:3306" || parsed.DBName != "usenexus" || parsed.User != "reader" || parsed.Passwd != "private" || parsed.TLSConfig != "skip-verify" {
					t.Fatalf("MySQL connection = %q %+v", driver, parsed)
				}
			},
		},
		{
			name:   "mysql unix socket",
			config: config.DatabaseConfig{Driver: "mysql", Host: "unix:///run/mysqld/mysqld.sock", Name: "usenexus"},
			check: func(t *testing.T, driver, dsn string) {
				parsed, err := mysql.ParseDSN(dsn)
				if err != nil {
					t.Fatalf("parse MySQL socket DSN: %v", err)
				}
				if driver != "mysql" || parsed.Net != "unix" || parsed.Addr != "/run/mysqld/mysqld.sock" {
					t.Fatalf("MySQL socket connection = %q %+v", driver, parsed)
				}
			},
		},
		{
			name:   "sql server",
			config: config.DatabaseConfig{Driver: "mssql", Host: "db.example.test", Port: 1444, Name: "usenexus", Username: "reader", Password: "private", SSLMode: "require"},
			check: func(t *testing.T, driver, dsn string) {
				parsed, err := url.Parse(dsn)
				if err != nil {
					t.Fatalf("parse SQL Server URL: %v", err)
				}
				if driver != "sqlserver" || parsed.Host != "db.example.test:1444" || parsed.User.Username() != "reader" || parsed.Query().Get("database") != "usenexus" || parsed.Query().Get("encrypt") != "true" || parsed.Query().Get("trustservercertificate") != "true" {
					t.Fatalf("SQL Server connection = %q %s", driver, dsn)
				}
			},
		},
		{
			name:   "libsql token",
			config: config.DatabaseConfig{Driver: "libsql", Host: "db.example.test", Token: "private"},
			check: func(t *testing.T, driver, dsn string) {
				parsed, err := url.Parse(dsn)
				if err != nil {
					t.Fatalf("parse libSQL URL: %v", err)
				}
				if driver != "libsql" || parsed.Scheme != "libsql" || parsed.Host != "db.example.test" || parsed.Query().Get("authToken") != "private" {
					t.Fatalf("libSQL connection = %q %s", driver, dsn)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			driver, dsn, err := DatabaseConnection(context.Background(), test.config, "", filepath.Join(t.TempDir(), "db"))
			if err != nil {
				t.Fatalf("build connection: %v", err)
			}
			test.check(t, driver, dsn)
		})
	}
}

func TestDatabaseConnectionRejectsInvalidOrAmbiguousSettings(t *testing.T) {
	tests := []struct {
		name   string
		config config.DatabaseConfig
	}{
		{name: "network host without driver", config: config.DatabaseConfig{Driver: "sqlite", Host: "db.example.test"}},
		{name: "JDBC URL", config: config.DatabaseConfig{Driver: "sqlite", URL: "jdbc:postgresql://db.example.test/usenexus"}},
		{name: "unknown URL scheme", config: config.DatabaseConfig{Driver: "sqlite", URL: "custom://db.example.test/usenexus"}},
		{name: "SQLite with network fields", config: config.DatabaseConfig{Driver: "sqlite", Name: "usenexus"}},
		{name: "unsupported driver", config: config.DatabaseConfig{Driver: "mongodb", Host: "db.example.test"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := DatabaseConnection(context.Background(), test.config, "", t.TempDir())
			if err == nil {
				t.Fatal("invalid connection settings were accepted")
			}
		})
	}
}

func TestDatabaseConnectionURLTakesPrecedenceOverFields(t *testing.T) {
	database := config.DatabaseConfig{Driver: "mysql", URL: "postgresql://reader:secret@db.example.test/usenexus", Host: "other.example.test", Name: "ignored"}
	driver, dsn, err := DatabaseConnection(context.Background(), database, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if driver != "pgx" || !strings.Contains(dsn, "db.example.test") || strings.Contains(dsn, "other.example.test") {
		t.Fatalf("URL did not take precedence over separate fields: driver=%q dsn=%q", driver, dsn)
	}
}

func TestDatabaseConnectionAddsSeparateLibSQLTokenOnlyWhenURLHasNone(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		want string
	}{
		{name: "separate token", url: "libsql://db.example.test", want: "separate-token"},
		{name: "URL token", url: "libsql://db.example.test?authToken=url-token", want: "url-token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, dsn, err := DatabaseConnection(context.Background(), config.DatabaseConfig{Driver: "libsql", URL: test.url, Token: "separate-token"}, "", t.TempDir())
			if err != nil {
				t.Fatalf("build libSQL connection: %v", err)
			}
			parsed, err := url.Parse(dsn)
			if err != nil {
				t.Fatalf("parse libSQL connection: %v", err)
			}
			if got := parsed.Query().Get("authToken"); got != test.want {
				t.Fatalf("authToken = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDatabaseConnectionAcceptsPostgresNativeAndSQLServerADO(t *testing.T) {
	postgres := config.DatabaseConfig{URL: `host=db.example.test port=5432 dbname=usenexus user=reader password='secret phrase' sslmode=require`}
	driver, dsn, err := DatabaseConnection(context.Background(), postgres, "", t.TempDir())
	if err != nil || driver != "pgx" || dsn != postgres.URL {
		t.Fatalf("PostgreSQL native connection = %q %q, %v", driver, dsn, err)
	}
	sqlServer := config.DatabaseConfig{URL: `Server=db.example.test,1444;Database=usenexus;User Id=reader;Password={secret;phrase};Encrypt=True;TrustServerCertificate=True`}
	driver, dsn, err = DatabaseConnection(context.Background(), sqlServer, "", t.TempDir())
	if err != nil {
		t.Fatalf("parse SQL Server ADO.NET connection: %v", err)
	}
	parsed, parseErr := url.Parse(dsn)
	if parseErr != nil {
		t.Fatalf("parse converted SQL Server URL: %v", parseErr)
	}
	password, _ := parsed.User.Password()
	if driver != "sqlserver" || parsed.Host != "db.example.test:1444" || parsed.Query().Get("database") != "usenexus" || parsed.Query().Get("encrypt") != "true" || parsed.Query().Get("trustservercertificate") != "true" || password != "secret;phrase" {
		t.Fatalf("converted SQL Server connection = %q %s", driver, dsn)
	}
}

func TestDatabaseConnectionEncodesRawPostgresUserInfo(t *testing.T) {
	password := "p@ss:word /?#"
	database := config.DatabaseConfig{URL: "postgres://reader:" + password + "@db.example.test:5432/usenexus?sslmode=require"}
	driver, dsn, err := DatabaseConnection(context.Background(), database, "", t.TempDir())
	if err != nil {
		t.Fatalf("parse raw PostgreSQL URL credentials: %v", err)
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse normalized PostgreSQL URL: %v", err)
	}
	gotPassword, ok := parsed.User.Password()
	if driver != "pgx" || !ok || gotPassword != password || parsed.Host != "db.example.test:5432" || parsed.Query().Get("sslmode") != "require" {
		t.Fatalf("normalized connection = driver %q, url %q", driver, dsn)
	}
}

func TestPostgresDatabaseTLSFilesResolveInsideConfigSSLDirectory(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root.pem", "client.pem", "client.key"} {
		mode := os.FileMode(0644)
		if name == "client.key" {
			mode = 0600
		}
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte("test material"), mode); err != nil {
			t.Fatal(err)
		}
	}
	driver, dsn, err := DatabaseConnection(context.Background(), config.DatabaseConfig{
		Driver:  "postgres",
		Host:    "db.example.test",
		SSLCA:   "root.pem",
		SSLCert: "client.pem",
		SSLKey:  "client.key",
	}, configDir, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("build PostgreSQL TLS connection: %v", err)
	}
	for _, expected := range []string{
		"sslmode='verify-full'",
		"sslrootcert='" + filepath.Join(sslDir, "root.pem") + "'",
		"sslcert='" + filepath.Join(sslDir, "client.pem") + "'",
		"sslkey='" + filepath.Join(sslDir, "client.key") + "'",
	} {
		if driver != "pgx" || !strings.Contains(dsn, expected) {
			t.Errorf("PostgreSQL TLS connection %q is missing %q", dsn, expected)
		}
	}
}

func TestDatabaseTLSFileSettingsRejectUnsafeOrIncompletePaths(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "key.pem"), []byte("private"), 0644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		database config.DatabaseConfig
	}{
		{name: "path traversal", database: config.DatabaseConfig{Driver: "pgx", Host: "db.example.test", SSLCA: "../root.pem"}},
		{name: "publicly readable key", database: config.DatabaseConfig{Driver: "pgx", Host: "db.example.test", SSLCert: "key.pem", SSLKey: "key.pem"}},
		{name: "certificate without key", database: config.DatabaseConfig{Driver: "pgx", Host: "db.example.test", SSLCert: "key.pem"}},
		{name: "CA with disabled TLS", database: config.DatabaseConfig{Driver: "pgx", Host: "db.example.test", SSLMode: "disable", SSLCA: "key.pem"}},
		{name: "unsupported libSQL client certificate", database: config.DatabaseConfig{Driver: "libsql", URL: "https://db.example.test", SSLCert: "key.pem", SSLKey: "key.pem"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := DatabaseConnection(context.Background(), test.database, configDir, t.TempDir()); err == nil {
				t.Fatal("invalid database TLS file settings were accepted")
			}
		})
	}
}

func TestLibSQLIgnoresDatabaseCAFile(t *testing.T) {
	driver, dsn, err := DatabaseConnection(context.Background(), config.DatabaseConfig{
		Driver: "libsql",
		Host:   "db.example.test",
		SSLCA:  "missing-ca.pem",
	}, t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("libSQL rejected unsupported ssl_ca setting: %v", err)
	}
	if driver != "libsql" || !strings.HasPrefix(dsn, "libsql://db.example.test") {
		t.Fatalf("libSQL connection changed unexpectedly: driver=%q dsn=%q", driver, dsn)
	}
}

func TestDatabaseURLOverridesSeparateTLSFileSettings(t *testing.T) {
	driver, dsn, err := DatabaseConnection(context.Background(), config.DatabaseConfig{
		Driver: "postgres",
		URL:    "postgres://reader@db.example.test/usenexus?sslmode=require",
		SSLCA:  "../ignored.pem",
	}, "", t.TempDir())
	if err != nil {
		t.Fatalf("URL precedence rejected ignored TLS fields: %v", err)
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if driver != "pgx" || parsed.Query().Get("sslmode") != "require" || parsed.Query().Get("sslrootcert") != "" {
		t.Fatalf("database URL did not remain authoritative: driver=%q dsn=%q", driver, dsn)
	}
}

func TestDatabaseConnectionRequiresPrivateHTTPHostForLibSQL(t *testing.T) {
	for _, raw := range []string{"https://127.0.0.1/db", "http://10.0.0.4/db"} {
		if _, _, err := DatabaseConnection(context.Background(), config.DatabaseConfig{URL: raw}, "", t.TempDir()); err != nil {
			t.Errorf("private libSQL URL %q rejected: %v", raw, err)
		}
	}
	if _, _, err := DatabaseConnection(context.Background(), config.DatabaseConfig{URL: "https://8.8.8.8/db"}, "", t.TempDir()); err == nil {
		t.Fatal("public HTTPS libSQL host was accepted")
	}
}
