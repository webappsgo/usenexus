package mailauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

func TestSignMessageProducesVerifiableSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: sender@example.test\r\nSubject: test\r\n\r\nbody\r\n")
	signed, err := SignMessage(raw, "EXAMPLE.TEST.", "mail-1", key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(signed), "DKIM-Signature: ") || !strings.HasSuffix(string(signed), string(raw)) {
		t.Fatalf("signed message did not preserve and prepend the message: %q", signed)
	}
	publicKey := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "mail-1._domainkey.example.test" {
				t.Fatalf("DKIM lookup name = %q", name)
			}
			return []string{"v=DKIM1; k=rsa; p=" + publicKey}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifications) != 1 || verifications[0].Err != nil {
		t.Fatalf("DKIM verifications = %#v, want one passing signature", verifications)
	}
}

func TestSignMessageCoversRFC8058UnsubscribeHeaders(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: list@example.test\r\nList-Unsubscribe: <https://example.test/users/unsubscribe/token>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody\r\n")
	signed, err := SignMessage(raw, "example.test", "mail", key)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{
		LookupTXT: func(string) ([]string, error) {
			return []string{"v=DKIM1; k=rsa; p=" + publicKey}, nil
		},
	})
	if err != nil || len(verifications) != 1 || verifications[0].Err != nil {
		t.Fatalf("DKIM verification = %#v, %v", verifications, err)
	}
	for _, header := range []string{"list-unsubscribe", "list-unsubscribe-post"} {
		found := false
		for _, signedHeader := range verifications[0].HeaderKeys {
			if strings.EqualFold(signedHeader, header) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("DKIM signature does not cover %s: %#v", header, verifications[0].HeaderKeys)
		}
	}
}

func TestSignMessageRejectsInvalidInputs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	validMessage := []byte("From: sender@example.test\r\n\r\nbody\r\n")
	tests := []struct {
		name     string
		message  []byte
		domain   string
		selector string
		signer   *rsa.PrivateKey
		wantErr  error
	}{
		{name: "domain header injection", message: validMessage, domain: "example.test\r\nX-Evil: yes", selector: "mail", signer: key, wantErr: ErrInvalidDKIMDomain},
		{name: "bad domain label", message: validMessage, domain: "-example.test", selector: "mail", signer: key, wantErr: ErrInvalidDKIMDomain},
		{name: "selector header injection", message: validMessage, domain: "example.test", selector: "mail; d=evil.test", signer: key, wantErr: ErrInvalidDKIMSelector},
		{name: "missing From", message: []byte("Subject: no author\r\n\r\nbody\r\n"), domain: "example.test", selector: "mail", signer: key, wantErr: ErrInvalidDKIMMessage},
		{name: "malformed message", message: []byte("not a header\r\n\r\nbody"), domain: "example.test", selector: "mail", signer: key, wantErr: ErrInvalidDKIMMessage},
		{name: "missing signer", message: validMessage, domain: "example.test", selector: "mail", wantErr: ErrInvalidDKIMKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := SignMessage(test.message, test.domain, test.selector, test.signer)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("SignMessage error = %v, want %v", err, test.wantErr)
			}
		})
	}
}
