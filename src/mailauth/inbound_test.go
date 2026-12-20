package mailauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

type testDNS struct {
	txt        map[string][]string
	err        error
	lookupErrs map[string]error
	lookups    []string
}

func (d *testDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	d.lookups = append(d.lookups, name)
	if err := d.lookupErrs[name]; err != nil {
		return nil, err
	}
	if d.err != nil {
		return nil, d.err
	}
	return d.txt[name], nil
}

func (d *testDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, nil
}

func (d *testDNS) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, nil
}

func (d *testDNS) LookupAddr(context.Context, string) ([]string, error) {
	return nil, nil
}

func TestCheckSPFAndDKIMWithoutDKIMSignature(t *testing.T) {
	checker := Checker{DNS: &testDNS{txt: map[string][]string{
		"example.test": {"v=spf1 ip4:192.0.2.1 -all"},
	}}}
	result := checker.Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "alice@example.test", []byte("From: alice@example.test\r\n\r\nhello\r\n"))
	if result.SPF != "pass" || result.SPFDomain != "example.test" {
		t.Fatalf("SPF result = %q for %q, want pass for example.test", result.SPF, result.SPFDomain)
	}
	if result.DKIM != "none" || result.Temporary {
		t.Fatalf("DKIM result = %q, temporary = %t, want none without temporary failure", result.DKIM, result.Temporary)
	}
}

func TestCheckDKIMAndDMARCWithAlignedSignature(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: author@example.test\r\nSubject: signed message\r\n\r\nbody\r\n")
	var signed bytes.Buffer
	err = dkim.Sign(&signed, bytes.NewReader(message), &dkim.SignOptions{
		Domain:   "example.test",
		Selector: "test",
		Signer:   privateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&privateKey.PublicKey))
	dns := &testDNS{txt: map[string][]string{
		"test._domainkey.example.test": {"v=DKIM1; k=rsa; p=" + publicKey},
		"_dmarc.example.test":          {"v=DMARC1; p=reject; adkim=s"},
	}}
	result := (Checker{DNS: dns}).Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "", signed.Bytes())
	if result.DKIM != "pass" || len(result.DKIMDomains) != 1 || result.DKIMDomains[0] != "example.test" {
		t.Fatalf("DKIM result = %#v, want passing signature for example.test", result)
	}
	if result.DMARC != "pass" || result.DMARCPolicy != "reject" {
		t.Fatalf("DMARC result = %#v, want strict DKIM alignment to pass under reject policy", result)
	}
}

func TestPassingDKIMSignatureOverridesTemporaryFailureOnOtherSignature(t *testing.T) {
	validKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	temporaryKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("From: author@example.test\r\nSubject: signed message\r\n\r\nbody\r\n")
	signatureHeader := func(selector string, key *rsa.PrivateKey) []byte {
		t.Helper()
		var signed bytes.Buffer
		if signErr := dkim.Sign(&signed, bytes.NewReader(message), &dkim.SignOptions{
			Domain: "example.test", Selector: selector, Signer: key,
		}); signErr != nil {
			t.Fatal(signErr)
		}
		headerBlock := bytes.SplitN(signed.Bytes(), []byte("\r\n\r\n"), 2)[0]
		var signature bytes.Buffer
		copying := false
		for _, line := range bytes.Split(headerBlock, []byte("\r\n")) {
			if strings.HasPrefix(strings.ToLower(string(line)), "dkim-signature:") {
				copying = true
			} else if copying && len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				break
			}
			if copying {
				signature.Write(line)
				signature.WriteString("\r\n")
			}
		}
		return signature.Bytes()
	}
	raw := append(signatureHeader("slow", temporaryKey), signatureHeader("good", validKey)...)
	raw = append(raw, message...)
	publicKey := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&validKey.PublicKey))
	dns := &testDNS{
		txt: map[string][]string{
			"good._domainkey.example.test": {"v=DKIM1; k=rsa; p=" + publicKey},
			"_dmarc.example.test":          {"v=DMARC1; p=reject; adkim=s"},
		},
		lookupErrs: map[string]error{
			"slow._domainkey.example.test": &net.DNSError{Err: "timeout", Name: "slow._domainkey.example.test", IsTimeout: true, IsTemporary: true},
		},
	}
	result := (Checker{DNS: dns}).Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "", raw)
	if result.DKIM != "pass" || result.Temporary {
		t.Fatalf("DKIM result = %#v, want pass without a temporary failure due to another signature", result)
	}
	if result.DMARC != "pass" {
		t.Fatalf("DMARC result = %q, want pass from the valid aligned signature", result.DMARC)
	}
}

func TestNullReversePathDoesNotUseHELOAsDMARCSPFIdentity(t *testing.T) {
	dns := &testDNS{txt: map[string][]string{
		"mx.example.test":        {"v=spf1 ip4:192.0.2.1 -all"},
		"_dmarc.mx.example.test": {"v=DMARC1; p=reject; aspf=s"},
	}}
	result := (Checker{DNS: dns}).Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "", []byte("From: sender@mx.example.test\r\nSubject: test\r\n\r\nbody\r\n"))
	if result.SPF != "pass" || result.SPFDomain != "" {
		t.Fatalf("SPF result = %#v, want HELO pass without a MAIL FROM identity", result)
	}
	if result.DMARC != "fail" {
		t.Fatalf("DMARC result = %q, want fail without an SPF MAIL FROM identifier", result.DMARC)
	}
}

func TestSPFDNSFailureIsTemporary(t *testing.T) {
	checker := Checker{DNS: &testDNS{err: errors.New("resolver unavailable")}}
	result := checker.Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "alice@example.test", []byte("From: alice@example.test\r\n\r\nhello\r\n"))
	if result.SPF != "temperror" || result.DKIM != "none" || !result.Temporary {
		t.Fatalf("result = %#v, want temporary SPF failure and no DKIM signature result", result)
	}
}

func TestDMARCUsesRelaxedSPFAlignmentAndPolicyDiscovery(t *testing.T) {
	dns := &testDNS{txt: map[string][]string{
		"_dmarc.news.example.test": {"v=DMARC1; p=reject; aspf=r"},
		"_dmarc.example.test":      {"v=DMARC1; p=reject; psd=n"},
	}}
	result := checkDMARC(context.Background(), dns, []byte("From: author@news.example.test\r\nSubject: test\r\n\r\nbody\r\n"), Result{
		SPF: "pass", SPFDomain: "mail.example.test", DKIM: "none",
	})
	if result.Result != "pass" || result.Policy != "reject" {
		t.Fatalf("DMARC result = %#v, want relaxed SPF alignment to pass with reject policy recorded", result)
	}
}

func TestDMARCMisalignmentFailsAndDNSFailureIsTemporary(t *testing.T) {
	dns := &testDNS{txt: map[string][]string{
		"_dmarc.example.test": {"v=DMARC1; p=reject; adkim=s; aspf=s"},
	}}
	raw := []byte("From: author@example.test\r\nSubject: test\r\n\r\nbody\r\n")
	result := checkDMARC(context.Background(), dns, raw, Result{SPF: "pass", SPFDomain: "other.test", DKIM: "none"})
	if result.Result != "fail" || result.Policy != "reject" {
		t.Fatalf("DMARC result = %#v, want fail with reject policy", result)
	}
	failedDNS := &testDNS{err: errors.New("resolver unavailable")}
	result = checkDMARC(context.Background(), failedDNS, raw, Result{SPF: "none", DKIM: "none"})
	if result.Result != "temperror" {
		t.Fatalf("DMARC result = %#v, want temporary DNS failure", result)
	}
}

func TestDMARCAlignedDKIMPassSurvivesSPFTemporaryError(t *testing.T) {
	dns := &testDNS{txt: map[string][]string{
		"_dmarc.example.test": {"v=DMARC1; p=reject; adkim=s"},
	}}
	result := checkDMARC(context.Background(), dns, []byte("From: author@example.test\r\nSubject: test\r\n\r\nbody\r\n"), Result{
		SPF: "temperror", DKIM: "pass", DKIMDomains: []string{"example.test"},
	})
	if result.Result != "pass" || result.Policy != "reject" {
		t.Fatalf("DMARC result = %#v, want aligned DKIM pass despite an unrelated SPF temporary error", result)
	}
}

func TestDMARCTreeWalkIsBounded(t *testing.T) {
	labels := "a.b.c.d.e.f.g.h.i.j.k.example.test"
	dns := &testDNS{}
	_, _, err := discoverDMARCPolicy(context.Background(), dns, labels)
	if err != nil {
		t.Fatal(err)
	}
	if len(dns.lookups) > 8 {
		t.Fatalf("DMARC performed %d lookups, want at most 8", len(dns.lookups))
	}
}

func TestCheckWithoutResolverFailsClosedAsTemporary(t *testing.T) {
	result := (Checker{}).Check(context.Background(), netip.MustParseAddr("192.0.2.1"), "mx.example.test", "alice@example.test", nil)
	if result.SPF != "temperror" || result.DKIM != "temperror" || !result.Temporary {
		t.Fatalf("result = %#v, want temporary failures without a resolver", result)
	}
}
