package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/webappsgo/usenexus/src/config"
)

func TestMySQLDatabaseTLSFilesRegisterVerifiedClientConfiguration(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "usenexus test database"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	for name, contents := range map[string][]byte{"root.pem": certificatePEM, "client.pem": certificatePEM} {
		if err := os.WriteFile(filepath.Join(sslDir, name), contents, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sslDir, "client.key"), privateKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	driver, dsn, err := DatabaseConnection(context.Background(), config.DatabaseConfig{
		Driver:  "mysql",
		Host:    "db.example.test",
		SSLCA:   "root.pem",
		SSLCert: "client.pem",
		SSLKey:  "client.key",
	}, configDir, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("build MySQL TLS connection: %v", err)
	}
	parsed, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MySQL TLS DSN: %v", err)
	}
	if driver != "mysql" || !strings.HasPrefix(parsed.TLSConfig, "usenexus-") || parsed.AllowFallbackToPlaintext {
		t.Fatalf("MySQL TLS connection = driver %q, TLS config %q, fallback %t", driver, parsed.TLSConfig, parsed.AllowFallbackToPlaintext)
	}
	sqlServerSettings := config.DatabaseConfig{
		Driver:  "sqlserver",
		Host:    "db.example.test",
		SSLCA:   "root.pem",
		SSLCert: "client.pem",
		SSLKey:  "client.key",
	}
	sqlServerDriver, sqlServerDSN, err := DatabaseConnection(context.Background(), sqlServerSettings, configDir, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("build SQL Server TLS connection: %v", err)
	}
	if sqlServerDriver != "sqlserver" {
		t.Fatalf("SQL Server driver = %q", sqlServerDriver)
	}
	connector, err := sqlServerClientCertificateConnector(sqlServerDSN, sqlServerSettings, configDir)
	if err != nil || connector == nil {
		t.Fatalf("create SQL Server client-certificate connector: %v", err)
	}
}
