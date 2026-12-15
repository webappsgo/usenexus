package server

import (
	"testing"

	"github.com/supatype/saml"
	"github.com/webappsgo/usenexus/src/config"
)

func TestSAMLExternalIdentifierRequiresStableMappingForTransientAndEmailNameIDs(t *testing.T) {
	for _, format := range []string{
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
	} {
		t.Run(format, func(t *testing.T) {
			assertion := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Format: format, Value: "unstable@example.test"}}}
			if _, err := samlExternalIdentifier(config.SAMLProvider{}, assertion, func(string) string { return "" }); err != errSAMLExternalIDUnavailable {
				t.Fatalf("unstable NameID without mapped external ID returned %q, %v", assertion.Subject.NameID.Value, err)
			}
			got, err := samlExternalIdentifier(config.SAMLProvider{}, assertion, func(field string) string {
				if field == "external_id" {
					return "stable-subject-42"
				}
				return ""
			})
			if err != nil || got != "stable-subject-42" {
				t.Fatalf("mapped external ID = %q, %v", got, err)
			}
		})
	}
}

func TestSAMLExternalIdentifierUsesPersistentNameID(t *testing.T) {
	assertion := &saml.Assertion{Subject: &saml.Subject{NameID: &saml.NameID{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", Value: "stable-name-id"}}}
	got, err := samlExternalIdentifier(config.SAMLProvider{}, assertion, func(string) string { return "other-mapped-id" })
	if err != nil || got != "stable-name-id" {
		t.Fatalf("persistent NameID = %q, %v", got, err)
	}
}
