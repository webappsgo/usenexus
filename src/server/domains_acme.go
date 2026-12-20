package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type encryptedACMECache struct {
	app    *App
	prefix string
}

func serverCertificateDomains(cfg config.ServerConfig) []string {
	configured := configuredServerCertificateDomains(cfg)
	seen := make(map[string]struct{}, len(configured))
	domains := make([]string, 0, len(configured))
	for _, value := range configured {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if host == "" || !config.IsValidSSLHost(host) {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		domains = append(domains, host)
	}
	return domains
}

func configuredServerCertificateDomains(cfg config.ServerConfig) []string {
	configured := cfg.SSL.LetsEncrypt.Domains
	if len(configured) == 0 {
		configured = append([]string(nil), domainListForMode(os.Getenv("DOMAIN"), cfg.Mode)...)
		if cfg.FQDN != "" {
			configured = append([]string{cfg.FQDN}, configured...)
		}
	}
	return configured
}

func (a *App) warnInvalidServerCertificateDomains(cfg config.ServerConfig) {
	if a.Logger == nil {
		return
	}
	for _, value := range configuredServerCertificateDomains(cfg) {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if host != "" && !config.IsValidSSLHost(host) {
			a.Logger.Warn("skipping Let's Encrypt certificate request for a non-public host", "host", host)
		}
	}
}

func serverCertificatePrimaryDomain(cfg config.ServerConfig) string {
	domains := serverCertificateDomains(cfg)
	if len(domains) == 0 {
		return ""
	}
	return domains[0]
}

func (cache encryptedACMECache) key(key string) string { return cache.prefix + key }

func (a *App) initCustomDomainACME() {
	if len(a.installationSecret()) != 32 {
		return
	}
	if err := a.validateServerDNSProvider(); err != nil {
		a.Logger.Error("construct configured DNS challenge provider", "error", err)
	}
	a.installCustomDomainACMEManager(a.newCustomDomainACMEManager(a.configSnapshot()))
	a.domainTLSConfig = a.customDomainTLSConfig
	a.domainHTTPHandler = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			manager := a.currentCustomDomainACMEManager()
			if manager != nil && a.configSnapshot().Server.SSL.LetsEncrypt.Challenge == "http-01" {
				manager.HTTPHandler(next).ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	a.issueDomainCert = func(_ context.Context, host string) error {
		manager := a.currentCustomDomainACMEManager()
		if manager == nil {
			return errors.New("automatic certificate manager is unavailable")
		}
		_, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		return err
	}
	a.issueDNSDomainCert = a.issueCustomDomainDNSCertificate
}

func (a *App) newCustomDomainACMEManager(cfg config.Config) *autocert.Manager {
	a.warnInvalidServerCertificateDomains(cfg.Server)
	client := &acme.Client{DirectoryURL: autocert.DefaultACMEDirectory}
	if cfg.Server.SSL.LetsEncrypt.Staging {
		client.DirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	manager := &autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		Cache:       encryptedACMECache{app: a, prefix: acmeCacheNamespace(cfg.Server.SSL.LetsEncrypt.Staging)},
		Email:       cfg.Server.SSL.LetsEncrypt.Email,
		Client:      client,
		RenewBefore: time.Duration(cfg.Server.Features.CustomDomains.SSLRenewalDays) * 24 * time.Hour,
		HostPolicy: func(ctx context.Context, host string) error {
			host = customDomainHost(host)
			for _, serverHost := range serverCertificateDomains(cfg.Server) {
				if host == serverHost {
					return nil
				}
			}
			domain, err := a.Store.CustomDomainByName(ctx, host)
			if err != nil {
				return err
			}
			if domain.IsWildcard || domain.Status != "active" || domain.VerificationStatus != "verified" {
				return errors.New("custom domain is not eligible for automatic certificate issuance")
			}
			return nil
		},
	}
	return manager
}

func acmeCacheNamespace(staging bool) string {
	if staging {
		return "letsencrypt-staging/"
	}
	return "letsencrypt-production/"
}

func (a *App) installCustomDomainACMEManager(manager *autocert.Manager) {
	a.domainACMEManagerMu.Lock()
	a.domainACMEManager = manager
	a.domainACMEManagerMu.Unlock()
}

func (a *App) currentCustomDomainACMEManager() *autocert.Manager {
	a.domainACMEManagerMu.RLock()
	defer a.domainACMEManagerMu.RUnlock()
	return a.domainACMEManager
}

func (a *App) customDomainTLSConfig() *tls.Config {
	manager := a.currentCustomDomainACMEManager()
	if manager == nil {
		return nil
	}
	base := manager.TLSConfig()
	base.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		active := a.currentCustomDomainACMEManager()
		if active == nil {
			return nil, errors.New("automatic certificate manager is unavailable")
		}
		host := customDomainHost(hello.ServerName)
		serverConfig := a.configSnapshot().Server
		serverHost := false
		for _, configuredHost := range serverCertificateDomains(serverConfig) {
			if host == configuredHost {
				serverHost = true
				break
			}
		}
		if serverHost && serverConfig.SSL.LetsEncrypt.Challenge == "dns-01" {
			certificatePath := filepath.Join(filepath.Dir(a.ConfigPath), "ssl", "letsencrypt", serverConfig.FQDN)
			certificate, err := tls.LoadX509KeyPair(filepath.Join(certificatePath, "fullchain.pem"), filepath.Join(certificatePath, "privkey.pem"))
			if err != nil {
				return nil, errors.New("DNS-01 server certificate is unavailable")
			}
			return &certificate, nil
		}
		if !serverHost {
			domain, err := a.cachedCustomDomain(hello.Context(), host)
			if err != nil {
				return nil, err
			}
			if domain.Status != "active" || domain.VerificationStatus != "verified" {
				return nil, errors.New("custom domain is not active and verified")
			}
			if domain.SSLChallenge == "dns-01" && domain.SSLCertPEM != "" && !containsProtocol(hello.SupportedProtos, "acme-tls/1") {
				certificate, certErr := a.customDomainCertificate(hello.Context(), domain)
				if certErr == nil {
					return certificate, nil
				}
			}
		}
		return active.GetCertificate(hello)
	}
	challenge := a.configSnapshot().Server.SSL.LetsEncrypt.Challenge
	if challenge == "http-01" || challenge == "dns-01" {
		base.NextProtos = removeProtocol(base.NextProtos, "acme-tls/1")
	}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		current := a.currentCustomDomainACMEManager()
		if current == nil {
			return nil, errors.New("automatic certificate manager is unavailable")
		}
		next := current.TLSConfig()
		next.GetCertificate = base.GetCertificate
		activeChallenge := a.configSnapshot().Server.SSL.LetsEncrypt.Challenge
		if activeChallenge == "http-01" || activeChallenge == "dns-01" {
			next.NextProtos = removeProtocol(next.NextProtos, "acme-tls/1")
		}
		return next, nil
	}
	return base.Clone()
}

func removeProtocol(protocols []string, removed string) []string {
	result := make([]string, 0, len(protocols))
	for _, protocol := range protocols {
		if protocol != removed {
			result = append(result, protocol)
		}
	}
	return result
}

func containsProtocol(protocols []string, wanted string) bool {
	for _, protocol := range protocols {
		if protocol == wanted {
			return true
		}
	}
	return false
}

func (a *App) customDomainCertificate(ctx context.Context, domain store.CustomDomain) (*tls.Certificate, error) {
	certCipher, err := base64.StdEncoding.DecodeString(domain.SSLCertPEM)
	if err != nil {
		return nil, err
	}
	keyCipher, err := base64.StdEncoding.DecodeString(domain.SSLKeyPEM)
	if err != nil {
		return nil, err
	}
	certPEM, _, err := a.decryptInstallationSecret(ctx, certCipher)
	if err != nil {
		return nil, err
	}
	keyPEM, _, err := a.decryptInstallationSecret(ctx, keyCipher)
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	if !leaf.NotAfter.After(time.Now()) {
		return nil, errors.New("custom domain certificate has expired")
	}
	certificate.Leaf = leaf
	return &certificate, nil
}

func (a *App) DomainTLSConfig() *tls.Config {
	if a.domainTLSConfig == nil {
		return nil
	}
	return a.domainTLSConfig()
}

func (cache encryptedACMECache) Get(ctx context.Context, key string) ([]byte, error) {
	var ciphertext []byte
	err := cache.app.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, cache.app.Store.Bind(`SELECT ciphertext FROM custom_domain_acme_cache WHERE cache_key = ?`), cache.key(key)).Scan(&ciphertext)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, autocert.ErrCacheMiss
	}
	if err != nil {
		return nil, fmt.Errorf("read encrypted ACME cache: %w", err)
	}
	plaintext, _, err := cache.app.decryptInstallationSecret(ctx, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt ACME cache: %w", err)
	}
	return plaintext, nil
}

func (cache encryptedACMECache) Put(ctx context.Context, key string, value []byte) error {
	if !strings.Contains(key, "+") {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(key)), ".")
		mainHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cache.app.configSnapshot().Server.FQDN)), ".")
		if mainHost != "" && host == mainHost {
			if strings.TrimSpace(cache.app.ConfigPath) == "" {
				return errors.New("server configuration path is required to persist an app-managed certificate")
			}
			certificate, err := tls.X509KeyPair(value, value)
			if err != nil {
				return fmt.Errorf("parse renewed app-managed certificate: %w", err)
			}
			if err := persistServerCertificate(filepath.Dir(cache.app.ConfigPath), mainHost, &certificate); err != nil {
				return err
			}
		}
	}
	ciphertext, err := service.EncryptSecret(cache.app.installationKey, value)
	if err != nil {
		return fmt.Errorf("encrypt ACME cache: %w", err)
	}
	query := cache.app.Store.Bind(`INSERT INTO custom_domain_acme_cache(cache_key, ciphertext) VALUES (?, ?) ON CONFLICT(cache_key) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = CURRENT_TIMESTAMP`)
	if err := cache.app.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, query, cache.key(key), ciphertext)
		return err
	}); err != nil {
		return fmt.Errorf("persist encrypted ACME cache: %w", err)
	}
	if !strings.Contains(key, "+") {
		host := strings.TrimPrefix(key, cache.prefix)
		if err := cache.persistIssuedCertificate(ctx, host, value); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

func (cache encryptedACMECache) Delete(ctx context.Context, key string) error {
	if err := cache.app.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, cache.app.Store.Bind(`DELETE FROM custom_domain_acme_cache WHERE cache_key = ?`), cache.key(key))
		return err
	}); err != nil {
		return fmt.Errorf("delete encrypted ACME cache: %w", err)
	}
	return nil
}

func (cache encryptedACMECache) persistIssuedCertificate(ctx context.Context, host string, data []byte) error {
	domain, err := cache.app.Store.CustomDomainByName(ctx, host)
	if err != nil {
		return err
	}
	privateBlock, certificatePEM := pem.Decode(data)
	if privateBlock == nil || !strings.Contains(privateBlock.Type, "PRIVATE KEY") {
		return errors.New("ACME cache entry has no private key")
	}
	certBlock, _ := pem.Decode(certificatePEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return errors.New("ACME cache entry has no certificate")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse issued custom domain certificate: %w", err)
	}
	encryptedCert, err := service.EncryptSecret(cache.app.installationKey, certificatePEM)
	if err != nil {
		return fmt.Errorf("encrypt issued custom domain certificate: %w", err)
	}
	encryptedKey, err := service.EncryptSecret(cache.app.installationKey, pem.EncodeToMemory(privateBlock))
	if err != nil {
		return fmt.Errorf("encrypt issued custom domain private key: %w", err)
	}
	if err := cache.app.Store.SetCustomDomainCertificate(ctx, domain.ID, base64.StdEncoding.EncodeToString(encryptedCert), base64.StdEncoding.EncodeToString(encryptedKey), time.Now().UTC(), certificate.NotAfter); err != nil {
		return err
	}
	cache.app.queueWebhookSummary(ctx, "tls.renewed", "TLS certificate renewed", "A TLS certificate was renewed for "+domain.Domain+".", "info")
	cache.app.invalidateCustomDomainCache()
	return nil
}

func customDomainHost(value string) string {
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		return strings.ToLower(strings.TrimSuffix(host, "."))
	}
	return strings.ToLower(strings.TrimSuffix(value, "."))
}
