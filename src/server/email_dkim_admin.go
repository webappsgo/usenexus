package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) handleDKIMSettingsAction(r *http.Request, username string) string {
	if a.Store == nil {
		return "The database is unavailable."
	}
	switch r.FormValue("action") {
	case "dkim_create_key":
		var signer crypto.Signer
		var algorithm string
		pemText := strings.TrimSpace(r.FormValue("dkim_private_key"))
		if pemText == "" {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return "Could not generate the DKIM key."
			}
			signer, algorithm = key, "rsa"
		} else {
			if len(pemText) > 12000 {
				return "The imported key is too large."
			}
			block, _ := pem.Decode([]byte(pemText))
			if block == nil {
				return "Import a valid PEM private key."
			}
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				if key, legacyErr := x509.ParsePKCS1PrivateKey(block.Bytes); legacyErr == nil {
					parsed, err = key, nil
				}
			}
			if err != nil {
				return "Import a supported RSA or Ed25519 private key."
			}
			var ok bool
			signer, ok = parsed.(crypto.Signer)
			if !ok {
				return "Import a supported RSA or Ed25519 private key."
			}
			switch key := signer.(type) {
			case *rsa.PrivateKey:
				if key.N.BitLen() < 2048 {
					return "RSA DKIM keys must be at least 2048 bits."
				}
				algorithm = "rsa"
			case ed25519.PrivateKey:
				algorithm = "ed25519"
			default:
				return "Import a supported RSA or Ed25519 private key."
			}
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(signer)
		if err != nil {
			return "Could not encode the DKIM key."
		}
		ciphertext, err := service.EncryptSecret(a.installationSecret(), privateDER)
		clear(privateDER)
		if err != nil {
			return "Could not encrypt the DKIM key."
		}
		publicDER, err := dkimPublicDNSBytes(signer.Public())
		if err != nil {
			clear(ciphertext)
			return "Could not encode the DKIM public key."
		}
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			clear(ciphertext)
			return "Could not create a DKIM key identifier."
		}
		id := hex.EncodeToString(idBytes)
		clear(idBytes)
		err = a.Store.CreateDKIMSigningKey(r.Context(), store.DKIMSigningKeyRecord{ID: id, Algorithm: algorithm, PublicKey: base64.StdEncoding.EncodeToString(publicDER), PrivateKeyCiphertext: ciphertext, CreatedAt: time.Now().UTC()})
		clear(ciphertext)
		if err != nil {
			return "Could not save the DKIM key."
		}
		a.recordAudit(r, audit.Entry{Event: "email.dkim_key_created", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: username}, Target: map[string]any{"type": "dkim_key", "id": id}, Details: map[string]any{"algorithm": algorithm}, Source: "web", Result: "success"})
		return ""
	case "dkim_save_domain":
		domain, err := normalizeDKIMDomain(r.FormValue("dkim_domain"))
		if err != nil {
			return err.Error()
		}
		selector := strings.TrimSpace(r.FormValue("dkim_selector"))
		if !validDKIMSelector(selector) {
			return "Use a selector containing only letters, digits, hyphens, or underscores (1–63 characters)."
		}
		keyID := strings.TrimSpace(r.FormValue("dkim_key_id"))
		if keyID == "" {
			return "Create or select a signing key first."
		}
		if _, err := a.Store.DKIMSigningKey(r.Context(), keyID); err != nil {
			return "The selected DKIM key does not exist."
		}
		var previousID, previousSelector string
		var overlapUntil *time.Time
		existingDomains, err := a.Store.ListDKIMDomains(r.Context())
		if err != nil {
			return "Could not load existing DKIM assignments; no changes were saved."
		}
		for _, existing := range existingDomains {
			if existing.Domain == domain {
				if existing.KeyID == keyID && existing.Selector == selector {
					previousID, previousSelector, overlapUntil = existing.PreviousKeyID, existing.PreviousSelector, existing.OverlapUntil
				} else {
					if existing.OverlapUntil != nil && existing.OverlapUntil.After(time.Now()) {
						return "Wait for the existing DKIM selector overlap to expire before rotating this domain again."
					}
					days, parseErr := strconv.Atoi(r.FormValue("dkim_overlap_days"))
					if parseErr != nil || days < 0 || days > 90 {
						return "Overlap must be between 0 and 90 days."
					}
					if days > 0 {
						previousID, previousSelector = existing.KeyID, existing.Selector
						end := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
						overlapUntil = &end
					}
				}
			}
		}
		record := store.DKIMDomainRecord{Domain: domain, KeyID: keyID, Selector: selector, Enabled: r.FormValue("dkim_enabled") == "1", PreviousKeyID: previousID, PreviousSelector: previousSelector, OverlapUntil: overlapUntil, UpdatedAt: time.Now().UTC()}
		if err := a.Store.SaveDKIMDomain(r.Context(), record); err != nil {
			return "Could not save the DKIM domain assignment."
		}
		a.recordAudit(r, audit.Entry{Event: "email.dkim_domain_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: username}, Target: map[string]any{"type": "domain", "domain": domain}, Details: map[string]any{"key_id": keyID, "selector": selector, "enabled": record.Enabled, "overlap_until": overlapUntil}, Source: "web", Result: "success"})
		return ""
	default:
		return "Unknown DKIM action."
	}
}

func dkimPublicDNSBytes(public crypto.PublicKey) ([]byte, error) {
	switch key := public.(type) {
	case *rsa.PublicKey:
		return x509.MarshalPKCS1PublicKey(key), nil
	case ed25519.PublicKey:
		return append([]byte(nil), key...), nil
	default:
		return nil, errors.New("unsupported DKIM public key")
	}
}

func normalizeDKIMDomain(value string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if len(domain) == 0 || len(domain) > 253 {
		return "", errors.New("enter a valid DNS domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("enter a valid DNS domain")
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", errors.New("enter a valid ASCII DNS domain")
			}
		}
	}
	return domain, nil
}

func validDKIMSelector(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// LoadActiveDKIMSigningKeys decrypts only enabled domain assignments for the mail sender.
func (a *App) LoadActiveDKIMSigningKeys(ctx context.Context) ([]service.DKIMSigningKey, error) {
	if a.Store == nil {
		return nil, nil
	}
	domains, err := a.Store.ListDKIMDomains(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]service.DKIMSigningKey, 0)
	for _, domain := range domains {
		if !domain.Enabled {
			continue
		}
		stored, err := a.Store.DKIMSigningKey(ctx, domain.KeyID)
		if err != nil {
			return nil, err
		}
		plain, err := service.DecryptSecret(a.installationSecret(), stored.PrivateKeyCiphertext)
		if err != nil {
			return nil, fmt.Errorf("decrypt DKIM key for %s: %w", domain.Domain, err)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(plain)
		clear(plain)
		if err != nil {
			return nil, errors.New("stored DKIM key is invalid")
		}
		signer, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, errors.New("stored DKIM key cannot sign")
		}
		keys = append(keys, service.DKIMSigningKey{Domain: domain.Domain, Selector: domain.Selector, Signer: signer, Enabled: true})
	}
	return keys, nil
}
