package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

type cloudflareEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

type cloudflareZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cloudflareRecord struct {
	ID string `json:"id"`
}

func (a *App) validateCloudflareToken(ctx context.Context, token string) error {
	var result struct {
		Status string `json:"status"`
	}
	if err := a.cloudflareRequest(ctx, token, http.MethodGet, "/user/tokens/verify", nil, &result); err != nil {
		return err
	}
	if result.Status != "active" {
		return errors.New("cloudflare API token is not active")
	}
	return nil
}

func (a *App) cloudflareRequest(ctx context.Context, token, method, endpoint string, input any, output any) (resultErr error) {
	baseURL := strings.TrimRight(a.cloudflareAPIBaseURL, "/")
	if baseURL == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode DNS provider request: %w", err)
		}
		body = strings.NewReader(string(encoded))
	}
	request, err := http.NewRequestWithContext(ctx, method, baseURL+endpoint, body)
	if err != nil {
		return fmt.Errorf("create DNS provider request: %w", err)
	}
	if requestID := RequestIDFromContext(ctx); requestID != "" {
		request.Header.Set("X-Request-ID", requestID)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return fmt.Errorf("DNS provider request failed: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close DNS provider response: %w", err))
		}
	}()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read DNS provider response: %w", err)
	}
	var envelope cloudflareEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil || !envelope.Success || response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("DNS provider rejected the request")
	}
	if output != nil {
		if err := json.Unmarshal(envelope.Result, output); err != nil {
			return fmt.Errorf("decode DNS provider response: %w", err)
		}
	}
	return nil
}

func (a *App) issueCustomDomainDNSCertificate(ctx context.Context, domain store.CustomDomain) error {
	a.domainACMEMu.Lock()
	defer a.domainACMEMu.Unlock()
	if domain.SSLProvider != "cloudflare" || domain.SSLCredentials == "" {
		return errors.New("SSL_PROVIDER_INVALID")
	}
	credentialsCipher, err := decodeCredentialCiphertext(domain.SSLCredentials)
	if err != nil {
		return errors.New("SSL_CREDENTIALS_INVALID")
	}
	credentials, _, err := a.decryptInstallationSecret(ctx, credentialsCipher)
	if err != nil {
		return errors.New("SSL_CREDENTIALS_INVALID")
	}
	var providerCredentials struct {
		APIToken string `json:"api_token"`
	}
	if err := json.Unmarshal(credentials, &providerCredentials); err != nil || providerCredentials.APIToken == "" {
		return errors.New("SSL_CREDENTIALS_INVALID")
	}
	if err := a.validateCloudflareToken(ctx, providerCredentials.APIToken); err != nil {
		return fmt.Errorf("SSL_CREDENTIALS_INVALID: %w", err)
	}
	client, err := a.customDomainACMEClient(ctx)
	if err != nil {
		return fmt.Errorf("initialize ACME account: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain.Domain))
	if err != nil {
		return fmt.Errorf("create ACME order: %w", err)
	}
	baseDomain := strings.TrimPrefix(domain.Domain, "*.")
	txtName := "_acme-challenge." + baseDomain
	zone, err := a.cloudflareZone(ctx, providerCredentials.APIToken, baseDomain)
	if err != nil {
		return err
	}
	for _, authorizationURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authorizationURL)
		if err != nil {
			return fmt.Errorf("read ACME authorization: %w", err)
		}
		if authorization.Status == acme.StatusValid {
			continue
		}
		challenge := findChallenge(authorization.Challenges, "dns-01")
		if challenge == nil {
			return errors.New("ACME server did not offer DNS-01")
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return fmt.Errorf("create DNS-01 challenge value: %w", err)
		}
		recordID, err := a.cloudflareCreateTXT(ctx, providerCredentials.APIToken, zone.ID, txtName, value)
		if err != nil {
			return err
		}
		func() {
			defer a.cloudflareDeleteTXT(recordID, providerCredentials.APIToken, zone.ID)
			if err = waitForTXTRecord(ctx, txtName, value); err != nil {
				return
			}
			if _, err = client.Accept(ctx, challenge); err != nil {
				return
			}
			_, err = client.WaitAuthorization(ctx, authorizationURL)
		}()
		if err != nil {
			return fmt.Errorf("complete DNS-01 authorization: %w", err)
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return fmt.Errorf("wait for ACME order: %w", err)
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("create certificate private key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: baseDomain}, DNSNames: []string{domain.Domain}}, privateKey)
	if err != nil {
		return fmt.Errorf("create certificate request: %w", err)
	}
	certificates, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return fmt.Errorf("issue ACME certificate: %w", err)
	}
	certificatePEM := make([]byte, 0)
	for _, certificate := range certificates {
		certificatePEM = append(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})...)
	}
	privateKeyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("encode certificate private key: %w", err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKeyDER})
	leaf, err := x509.ParseCertificate(certificates[0])
	if err != nil {
		return fmt.Errorf("parse issued certificate: %w", err)
	}
	encryptedCert, err := service.EncryptSecret(a.installationSecret(), certificatePEM)
	if err != nil {
		return fmt.Errorf("encrypt issued certificate: %w", err)
	}
	encryptedKey, err := service.EncryptSecret(a.installationSecret(), privateKeyPEM)
	if err != nil {
		return fmt.Errorf("encrypt issued private key: %w", err)
	}
	if err := a.Store.SetCustomDomainCertificate(ctx, domain.ID, encodeCredentialCiphertext(encryptedCert), encodeCredentialCiphertext(encryptedKey), time.Now().UTC(), leaf.NotAfter); err != nil {
		return err
	}
	a.queueWebhookSummary(ctx, "tls.renewed", "TLS certificate renewed", "A TLS certificate was renewed for "+domain.Domain+".", "info")
	a.invalidateCustomDomainCache()
	return nil
}

func (a *App) customDomainACMEClient(ctx context.Context) (*acme.Client, error) {
	cache := encryptedACMECache{app: a}
	accountData, err := cache.Get(ctx, "custom-domain-acme-account-key")
	var key *ecdsa.PrivateKey
	if errors.Is(err, autocert.ErrCacheMiss) {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		encoded, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		accountData = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
		if err := cache.Put(ctx, "custom-domain-acme-account-key", accountData); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		block, _ := pem.Decode(accountData)
		if block == nil {
			return nil, errors.New("stored ACME account key is invalid")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		var ok bool
		key, ok = parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("stored ACME account key has an unsupported type")
		}
	}
	directoryURL := autocert.DefaultACMEDirectory
	accountURIKey := "custom-domain-acme-account-uri-production"
	if a.configSnapshot().Server.SSL.LetsEncrypt.Staging {
		directoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
		accountURIKey = "custom-domain-acme-account-uri-staging"
	}
	client := &acme.Client{Key: key, DirectoryURL: directoryURL}
	accountURI, err := cache.Get(ctx, accountURIKey)
	if err == nil {
		client.KID = acme.KeyID(string(accountURI))
		return client, nil
	}
	if !errors.Is(err, autocert.ErrCacheMiss) {
		return nil, err
	}
	contact := []string{}
	if address := strings.TrimSpace(a.configSnapshot().Server.SSL.LetsEncrypt.Email); address != "" {
		contact = append(contact, "mailto:"+address)
	}
	account, err := client.Register(ctx, &acme.Account{Contact: contact}, acme.AcceptTOS)
	if err != nil {
		return nil, err
	}
	client.KID = acme.KeyID(account.URI)
	if err := cache.Put(ctx, accountURIKey, []byte(account.URI)); err != nil {
		return nil, err
	}
	return client, nil
}

func (a *App) cloudflareZone(ctx context.Context, token, domain string) (cloudflareZone, error) {
	labels := strings.Split(domain, ".")
	for start := len(labels) - 2; start >= 0; start-- {
		name := strings.Join(labels[start:], ".")
		var zones []cloudflareZone
		endpoint := "/zones?name=" + url.QueryEscape(name)
		if err := a.cloudflareRequest(ctx, token, http.MethodGet, endpoint, nil, &zones); err != nil {
			continue
		}
		for _, zone := range zones {
			if zone.Name == name && zone.Status == "active" {
				return zone, nil
			}
		}
	}
	return cloudflareZone{}, errors.New("SSL_PROVIDER_INVALID: no active Cloudflare DNS zone is available for the domain")
}

func (a *App) cloudflareCreateTXT(ctx context.Context, token, zoneID, name, value string) (string, error) {
	var record cloudflareRecord
	input := map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 120, "proxied": false}
	if err := a.cloudflareRequest(ctx, token, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", input, &record); err != nil {
		return "", fmt.Errorf("create DNS-01 TXT record: %w", err)
	}
	if record.ID == "" {
		return "", errors.New("DNS provider returned no record ID")
	}
	return record.ID, nil
}

func (a *App) cloudflareDeleteTXT(recordID, token, zoneID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = a.cloudflareRequest(ctx, token, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil, nil)
}

func waitForTXTRecord(ctx context.Context, name, value string) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	for {
		values, err := net.DefaultResolver.LookupTXT(ctx, name)
		if err == nil {
			for _, candidate := range values {
				if candidate == value {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("DNS-01 TXT record did not propagate before timeout")
		case <-ticker.C:
		}
	}
}

func findChallenge(challenges []*acme.Challenge, challengeType string) *acme.Challenge {
	for _, challenge := range challenges {
		if challenge.Type == challengeType {
			return challenge
		}
	}
	return nil
}

func encodeCredentialCiphertext(ciphertext []byte) string {
	return base64.StdEncoding.EncodeToString(ciphertext)
}

func decodeCredentialCiphertext(value string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(value))
}
