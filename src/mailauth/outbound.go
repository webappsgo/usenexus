package mailauth

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/mail"
	"reflect"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"golang.org/x/net/idna"
)

var (
	ErrInvalidDKIMDomain   = errors.New("mailauth: invalid DKIM signing domain")
	ErrInvalidDKIMSelector = errors.New("mailauth: invalid DKIM selector")
	ErrInvalidDKIMMessage  = errors.New("mailauth: invalid RFC 5322 message")
	ErrInvalidDKIMKey      = errors.New("mailauth: invalid DKIM signing key")
)

// SignMessage prepends a DKIM-Signature field to a raw RFC 5322 message.
// RSA keys must be at least 1024 bits as required by RFC 8301; Ed25519 keys
// are supported by RFC 8463. Applications should prefer RSA keys of 2048 bits
// or more for interoperability.
func SignMessage(raw []byte, domain, selector string, signer crypto.Signer) ([]byte, error) {
	domain, err := NormalizeSigningDomain(domain)
	if err != nil {
		return nil, err
	}
	if !validDKIMSelector(selector) {
		return nil, ErrInvalidDKIMSelector
	}
	if err := validateDKIMSigner(signer); err != nil {
		return nil, err
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["From"]) == 0 {
		return nil, ErrInvalidDKIMMessage
	}
	var signed bytes.Buffer
	if err := dkim.Sign(&signed, bytes.NewReader(raw), &dkim.SignOptions{
		Domain: domain, Selector: selector, Signer: signer,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
	}); err != nil {
		return nil, fmt.Errorf("mailauth: sign DKIM message: %w", err)
	}
	return signed.Bytes(), nil
}

// NormalizeSigningDomain validates and returns the ASCII DNS form used for DKIM.
func NormalizeSigningDomain(domain string) (string, error) {
	if domain == "" || strings.TrimSpace(domain) != domain || strings.ContainsAny(domain, "\r\n\x00") {
		return "", ErrInvalidDKIMDomain
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(domain), "."))
	if err != nil || len(ascii) == 0 || len(ascii) > 253 {
		return "", ErrInvalidDKIMDomain
	}
	for _, label := range strings.Split(ascii, ".") {
		if !validDNSLabel(label) {
			return "", ErrInvalidDKIMDomain
		}
	}
	return ascii, nil
}

func validDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func validDKIMSelector(selector string) bool {
	if selector == "" || len(selector) > 63 || strings.TrimSpace(selector) != selector {
		return false
	}
	for _, r := range selector {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return selector[0] != '-' && selector[len(selector)-1] != '-'
}

func validateDKIMSigner(signer crypto.Signer) error {
	if signer == nil || (reflect.ValueOf(signer).Kind() == reflect.Pointer && reflect.ValueOf(signer).IsNil()) {
		return ErrInvalidDKIMKey
	}
	switch publicKey := signer.Public().(type) {
	case *rsa.PublicKey:
		if publicKey == nil || publicKey.N == nil || publicKey.N.BitLen() < 1024 || publicKey.E < 3 {
			return ErrInvalidDKIMKey
		}
	case ed25519.PublicKey:
		if len(publicKey) != ed25519.PublicKeySize {
			return ErrInvalidDKIMKey
		}
	default:
		return ErrInvalidDKIMKey
	}
	return nil
}
