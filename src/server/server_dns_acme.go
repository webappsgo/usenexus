package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/crypto/acme"
)

func (a *App) validateServerDNSProvider() error {
	settings := a.configSnapshot().Server.SSL.LetsEncrypt
	if settings.Challenge != "dns-01" {
		return nil
	}
	_, err := newDNSChallengeProvider(settings.DNSProvider, settings.DNSCredentials)
	return err
}

func (a *App) renewServerDNSCertificate(ctx context.Context) error {
	cfg := a.configSnapshot().Server
	settings := cfg.SSL.LetsEncrypt
	domains := serverCertificateDomains(cfg)
	if len(domains) == 0 || net.ParseIP(domains[0]) != nil || strings.ContainsAny(domains[0], `/\`) {
		return errors.New("DNS-01 certificate issuance requires a configured DNS hostname")
	}
	provider, err := newDNSChallengeProvider(settings.DNSProvider, settings.DNSCredentials)
	if err != nil {
		return err
	}
	client, err := a.customDomainACMEClient(ctx)
	if err != nil {
		return errors.New("initialize ACME account for DNS-01 certificate")
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return errors.New("create DNS-01 certificate order")
	}
	for _, authorizationURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authorizationURL)
		if err != nil {
			return errors.New("read DNS-01 authorization")
		}
		if authorization.Status == acme.StatusValid {
			continue
		}
		challengeRequest := findChallenge(authorization.Challenges, "dns-01")
		if challengeRequest == nil {
			return errors.New("ACME server did not offer DNS-01")
		}
		if err := a.completeServerDNSAuthorization(ctx, client, provider, authorization.Identifier.Value, authorizationURL, challengeRequest); err != nil {
			return err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return errors.New("wait for DNS-01 certificate order")
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return errors.New("create server certificate private key")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains}, privateKey)
	if err != nil {
		return errors.New("create server certificate request")
	}
	certificates, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil || len(certificates) == 0 {
		return errors.New("issue server DNS-01 certificate")
	}
	certificate := &tls.Certificate{Certificate: certificates, PrivateKey: privateKey}
	if _, err := x509.ParseCertificate(certificates[0]); err != nil {
		return errors.New("parse issued server certificate")
	}
	if err := persistServerCertificate(filepath.Dir(a.ConfigPath), cfg.FQDN, certificate); err != nil {
		return errors.New("persist issued server certificate")
	}
	if err := a.Store.SetAppSecret(ctx, store.AppSecret{Name: "dns_validated_at", Value: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		return fmt.Errorf("persist DNS credential validation time: %w", err)
	}
	return nil
}

func (a *App) completeServerDNSAuthorization(ctx context.Context, client *acme.Client, provider challenge.Provider, domain, authorizationURL string, challengeRequest *acme.Challenge) error {
	keyAuth := challengeRequest.Token
	thumbprint, err := acme.JWKThumbprint(client.Key.Public())
	if err != nil {
		return errors.New("create DNS-01 account thumbprint")
	}
	keyAuth += "." + thumbprint
	recordValue, err := client.DNS01ChallengeRecord(challengeRequest.Token)
	if err != nil {
		return errors.New("create DNS-01 challenge value")
	}
	if err := provider.Present(ctx, domain, challengeRequest.Token, keyAuth); err != nil {
		return errors.New("DNS provider failed to present the challenge")
	}
	cleanContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	defer func() { _ = provider.CleanUp(cleanContext, domain, challengeRequest.Token, keyAuth) }()
	if err := waitForTXTRecord(ctx, "_acme-challenge."+strings.TrimSuffix(domain, "."), recordValue); err != nil {
		return errors.New("DNS-01 challenge record did not propagate")
	}
	if _, err := client.Accept(ctx, challengeRequest); err != nil {
		return errors.New("ACME server rejected the DNS-01 challenge")
	}
	if _, err := client.WaitAuthorization(ctx, authorizationURL); err != nil {
		return errors.New("DNS-01 authorization failed")
	}
	return nil
}
