package cache

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestParseCacheURLSchemes(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantScheme string
		wantUser   string
		wantPass   string
		wantDB     string
	}{
		{name: "redis", input: "redis://alice:secret@cache.example:6380/4", wantScheme: "redis", wantUser: "alice", wantPass: "secret", wantDB: "/4"},
		{name: "rediss", input: "rediss://cache.example:6380/2", wantScheme: "rediss", wantDB: "/2"},
		{name: "valkey", input: "valkey://:secret@cache.example/0", wantScheme: "redis", wantPass: "secret", wantDB: "/0"},
		{name: "valkeys", input: "valkeys://cache.example/1", wantScheme: "rediss", wantDB: "/1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := parseCacheURL(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Scheme != test.wantScheme || parsed.Path != test.wantDB {
				t.Fatalf("scheme/path = %q%q, want %q%q", parsed.Scheme, parsed.Path, test.wantScheme, test.wantDB)
			}
			if parsed.User != nil {
				if got := parsed.User.Username(); got != test.wantUser {
					t.Errorf("username = %q, want %q", got, test.wantUser)
				}
				pass, _ := parsed.User.Password()
				if pass != test.wantPass {
					t.Errorf("password = %q, want %q", pass, test.wantPass)
				}
			}
		})
	}
}

func TestResolveConnectionURLOverridesFields(t *testing.T) {
	settings := config.CacheConfig{
		URL:  "rediss://url-user:url-password@cache.example:6381/5",
		Host: "ignored.example", Port: 6382, Username: "ignored-user", Password: "ignored-password", DB: 3,
	}
	resolved, err := resolveConnection("redis", settings, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.addr != "cache.example:6381" || resolved.username != "url-user" || resolved.password != "url-password" || resolved.database != 5 {
		t.Fatalf("URL settings did not override fields: %#v", resolved)
	}
	if resolved.tlsConfig == nil {
		t.Fatal("rediss URL did not enable TLS")
	}
	want := []string{"server.cache.host", "server.cache.port", "server.cache.username", "server.cache.password", "server.cache.db"}
	if got := ignoredURLSettings(settings); !reflect.DeepEqual(got, want) {
		t.Fatalf("ignored settings = %#v, want %#v", got, want)
	}
}

func TestCacheMemoryPrefixCopyAndExpiry(t *testing.T) {
	cache, err := New(context.Background(), config.CacheConfig{Type: "memory", Prefix: "test:", TTL: "20ms"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("value")
	if err := cache.Set(context.Background(), "key", input, 0); err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	got, err := cache.Get(context.Background(), "key")
	if err != nil || string(got) != "value" {
		t.Fatalf("Get() = %q, %v; want value", got, err)
	}
	got[0] = 'Y'
	got, err = cache.Get(context.Background(), "key")
	if err != nil || string(got) != "value" {
		t.Fatalf("Get() did not return a copy: %q, %v", got, err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := cache.Get(context.Background(), "key"); err != ErrMiss {
		t.Fatalf("expired Get() error = %v, want ErrMiss", err)
	}
	if cache.IsExternal() {
		t.Fatal("memory backend reported external")
	}
	if err := cache.Probe(context.Background()); err != nil {
		t.Fatalf("memory probe: %v", err)
	}
}

func TestCacheNoneBackend(t *testing.T) {
	cache, err := New(context.Background(), config.CacheConfig{Type: "none"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Set(context.Background(), "key", []byte("value"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(context.Background(), "key"); err != ErrMiss {
		t.Fatalf("Get() error = %v, want ErrMiss", err)
	}
	if err := cache.Probe(context.Background()); err != nil {
		t.Fatalf("none probe: %v", err)
	}
	if _, _, err := cache.AllowRateLimit(context.Background(), "key", 1, time.Minute, time.Now()); err != ErrNotExternal {
		t.Fatalf("AllowRateLimit() error = %v, want ErrNotExternal", err)
	}
}

func TestResolveTLSFileRejectsTraversalAndInsecureKey(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTLSFile(configDir, "../outside.pem", "server.cache.tls_ca", false); err == nil {
		t.Fatal("path traversal was accepted")
	}
	keyPath := filepath.Join(sslDir, "client.key")
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTLSFile(configDir, "client.key", "server.cache.tls_key", true); err != nil {
		t.Fatalf("secure key was rejected: %v", err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTLSFile(configDir, "client.key", "server.cache.tls_key", true); err == nil {
		t.Fatal("group/world-readable private key was accepted")
	}
}

func TestCacheTLSCASelectsVerificationAndDisableConflictFails(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(sslDir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	settings := config.CacheConfig{Type: "redis", TLSCA: "ca.pem"}
	resolved, err := resolveConnection("redis", settings, configDir)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.tlsConfig == nil || resolved.tlsConfig.InsecureSkipVerify || resolved.tlsConfig.RootCAs == nil {
		t.Fatalf("CA did not select verified TLS: %+v", resolved.tlsConfig)
	}

	skip := true
	settings.TLSSkipVerify = &skip
	resolved, err = resolveConnection("redis", settings, configDir)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.tlsConfig == nil || !resolved.tlsConfig.InsecureSkipVerify {
		t.Fatalf("explicit tls_skip_verify was ignored: %+v", resolved.tlsConfig)
	}

	disable := false
	settings.TLS = &disable
	if _, err := resolveConnection("redis", settings, configDir); err == nil {
		t.Fatal("tls:false with tls_ca was accepted")
	}
}
