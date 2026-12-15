package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestCaptureConfigRedactsBackupSecretsAndCapturesTrees(t *testing.T) {
	root := t.TempDir()
	for path, contents := range map[string]string{
		"server.yml":             "server:\n  mode: production\n",
		"secrets.yml":            "server:\n  token: operator-secret\n  backup:\n    encryption_password: archive-secret\n  notifications:\n    email:\n      smtp:\n        password: smtp-secret\n",
		"server.d/overrides.yml": "server:\n  port: 8080\n",
		"assets/logo.svg":        "<svg/>",
		"template/welcome.html":  "Welcome",
	} {
		fullPath := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := CaptureConfig(root, false)
	if err != nil {
		t.Fatal(err)
	}
	contents := make(map[string]string, len(files))
	for _, file := range files {
		contents[file.Path] = string(file.Data)
	}
	for _, path := range []string{"server.yml", "secrets.yml", "server.d/overrides.yml", "assets/logo.svg", "template/welcome.html"} {
		if _, ok := contents[path]; !ok {
			t.Errorf("backup omitted %q", path)
		}
	}
	for _, secret := range []string{"operator-secret", "archive-secret"} {
		if strings.Contains(contents["secrets.yml"], secret) {
			t.Errorf("backup secrets retained %q", secret)
		}
	}
	if !strings.Contains(contents["secrets.yml"], "smtp-secret") {
		t.Fatal("backup unexpectedly redacted unrelated SMTP credential")
	}
}

func TestCaptureConfigIncludesOnlyReferencedConnectionAndSyslogTLSFiles(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"server.yml":              "server: {}\n",
		"ssl/database-ca.pem":     "database ca",
		"ssl/database-client.crt": "database cert",
		"ssl/database-client.key": "database key",
		"ssl/cache-ca.pem":        "cache ca",
		"ssl/cache-client.crt":    "cache cert",
		"ssl/cache-client.key":    "cache key",
		"ssl/syslog-ca.pem":       "syslog ca",
		"ssl/syslog-client.crt":   "syslog cert",
		"ssl/syslog-client.key":   "syslog key",
		"ssl/unreferenced.pem":    "private unrelated data",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Config{}
	cfg.Database.SSLCA = "database-ca.pem"
	cfg.Database.SSLCert = "database-client.crt"
	cfg.Database.SSLKey = "database-client.key"
	cfg.Server.Cache.TLSCA = "cache-ca.pem"
	cfg.Server.Cache.TLSCert = "cache-client.crt"
	cfg.Server.Cache.TLSKey = "cache-client.key"
	cfg.Server.Logs.Remote.Syslog.TLS.CAFile = "syslog-ca.pem"
	cfg.Server.Logs.Remote.Syslog.TLS.ClientCertFile = "syslog-client.crt"
	cfg.Server.Logs.Remote.Syslog.TLS.ClientKeyFile = "syslog-client.key"
	files, err := CaptureConfigWithSettings(root, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]string, len(files))
	for _, file := range files {
		seen[file.Path] = string(file.Data)
	}
	for name, want := range map[string]string{
		"ssl/database-ca.pem":     "database ca",
		"ssl/database-client.crt": "database cert",
		"ssl/database-client.key": "database key",
		"ssl/cache-ca.pem":        "cache ca",
		"ssl/cache-client.crt":    "cache cert",
		"ssl/cache-client.key":    "cache key",
		"ssl/syslog-ca.pem":       "syslog ca",
		"ssl/syslog-client.crt":   "syslog cert",
		"ssl/syslog-client.key":   "syslog key",
	} {
		if seen[name] != want {
			t.Errorf("captured %s = %q, want %q", name, seen[name], want)
		}
	}
	if _, exists := seen["ssl/unreferenced.pem"]; exists {
		t.Fatal("backup included an unreferenced SSL file")
	}
	withSSL, err := CaptureConfigWithSettings(root, true, cfg)
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]int)
	for _, file := range withSSL {
		counts[file.Path]++
	}
	for _, name := range []string{
		"ssl/database-ca.pem", "ssl/database-client.crt", "ssl/database-client.key",
		"ssl/cache-ca.pem", "ssl/cache-client.crt", "ssl/cache-client.key",
		"ssl/syslog-ca.pem", "ssl/syslog-client.crt", "ssl/syslog-client.key",
	} {
		if counts[name] != 1 {
			t.Errorf("full SSL backup contains %s %d times", name, counts[name])
		}
	}
}

func TestCaptureConfigRejectsReferencedSyslogTLSFileSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sslDir := filepath.Join(root, "ssl")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.pem")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sslDir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{}
	cfg.Server.Logs.Remote.Syslog.TLS.CAFile = "ca.pem"
	if _, err := CaptureConfigWithSettings(root, false, cfg); err == nil {
		t.Fatal("backup captured a referenced TLS symlink")
	}
}

func TestCaptureConfigRejectsConnectionTLSPathTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "outside.pem"), []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := config.Config{}
	settings.Database.SSLCA = "../outside.pem"
	if _, err := CaptureConfigWithSettings(root, false, settings); err == nil {
		t.Fatal("backup captured a database TLS file outside config_dir/ssl")
	}
}

func TestCaptureConfigIncludesAndRewritesExternalServerTLSFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	externalDir := t.TempDir()
	certPath, keyPath := filepath.Join(externalDir, "fullchain.pem"), filepath.Join(externalDir, "privkey.pem")
	for path, content := range map[string]string{certPath: "certificate", keyPath: "private-key"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	override := "server:\n  ssl:\n    cert: " + certPath + "\n    key: " + keyPath + "\n"
	if err := os.MkdirAll(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "tls.yml"), []byte(override), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{}
	cfg.Server.SSL.Cert, cfg.Server.SSL.Key = certPath, keyPath
	files, err := CaptureConfigWithSettings(root, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]string, len(files))
	for _, file := range files {
		seen[file.Path] = string(file.Data)
	}
	if seen["ssl-external/server-cert.pem"] != "certificate" || seen["ssl-external/server-key.pem"] != "private-key" {
		t.Fatalf("external TLS files missing from archive: %#v", seen)
	}
	if strings.Contains(seen["server.d/tls.yml"], certPath) || strings.Contains(seen["server.d/tls.yml"], keyPath) || !strings.Contains(seen["server.d/tls.yml"], "ssl/server-cert.pem") || !strings.Contains(seen["server.d/tls.yml"], "ssl/server-key.pem") {
		t.Fatalf("external certificate paths were not rewritten: %s", seen["server.d/tls.yml"])
	}
}
