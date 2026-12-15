package server

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestMapOIDCIdentityUsesConfiguredClaims(t *testing.T) {
	provider := config.OIDCProvider{ClaimsMapping: map[string]string{
		"username": "login", "email": "mail", "name": "full_name", "groups": "roles",
	}}
	got := mapOIDCIdentity(provider, "stable-subject", map[string]any{
		"login": "@riley", "mail": "riley@example.test", "full_name": "Riley", "roles": []any{"ops", "staff"},
	})
	if got.ExternalID != "stable-subject" || got.Username != "@riley" || got.Email != "riley@example.test" || got.DisplayName != "Riley" {
		t.Fatalf("mapped identity = %#v", got)
	}
	if !reflect.DeepEqual(got.Groups, []string{"ops", "staff"}) {
		t.Fatalf("mapped groups = %#v", got.Groups)
	}
}

func TestNormalizeExternalCandidate(t *testing.T) {
	cases := map[string]string{
		"@riley":             "riley",
		"riley@example.test": "riley",
		"":                   "subject-1",
	}
	for input, want := range cases {
		var got string
		if input == "" {
			got = normalizeExternalCandidate("", "", "subject-1")
		} else {
			got = normalizeExternalCandidate(input, "", "")
		}
		if got != want {
			t.Errorf("normalizeExternalCandidate(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestExternalUsernameAvailabilityUsesGlobalRegistry(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreateUser(ctx, store.User{Username: "existing-user", Email: "existing@example.test", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, app.Store.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'org', ?)`), "existing-org", "org-id")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"existing-user", "existing-org", "admin"} {
		available, err := app.externalUsernameAvailable(ctx, username, "user")
		if err != nil || available {
			t.Errorf("reserved or claimed username %q: available=%v err=%v", username, available, err)
		}
	}
	if available, err := app.externalUsernameAvailable(ctx, "available-user", "user"); err != nil || !available {
		t.Fatalf("unused username availability = %v, %v", available, err)
	}
}

func TestSuggestExternalUsernameIsRandomAndChecksAvailability(t *testing.T) {
	attempts := 0
	username, err := suggestExternalUsername("riley", "user", func(candidate string) (bool, error) {
		attempts++
		if len(candidate) != len("riley")+6 || !strings.HasPrefix(candidate, "riley") {
			t.Errorf("suggestion %q does not append six digits", candidate)
		}
		for _, digit := range candidate[len("riley"):] {
			if digit < '0' || digit > '9' {
				t.Errorf("suggestion %q has a non-numeric suffix", candidate)
			}
		}
		return attempts == 2, nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("suggestion = %q after %d availability checks, err=%v", username, attempts, err)
	}
	if _, err := suggestExternalUsername("riley", "user", func(string) (bool, error) { return false, nil }); err == nil {
		t.Fatal("suggestion returned an unverified fallback after exhausting attempts")
	}
	wantErr := errors.New("registry unavailable")
	if _, err := suggestExternalUsername("riley", "user", func(string) (bool, error) { return false, wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("availability error = %v, want %v", err, wantErr)
	}
}

func TestExternalAuthRoutesRequireEnabledProviders(t *testing.T) {
	t.Run("OIDC", func(t *testing.T) {
		if hasEnabledOIDCProvider(config.OIDCConfig{Enabled: true, Providers: []config.OIDCProvider{{Enabled: false}}}) {
			t.Fatal("disabled OIDC provider was treated as active")
		}
		if !hasEnabledOIDCProvider(config.OIDCConfig{Enabled: true, Providers: []config.OIDCProvider{{Enabled: true}}}) {
			t.Fatal("enabled OIDC provider was not recognized")
		}
	})
	t.Run("LDAP", func(t *testing.T) {
		if hasEnabledLDAPProvider(config.LDAPConfig{Enabled: false, Providers: []config.LDAPProvider{{Enabled: true}}}) {
			t.Fatal("disabled LDAP family was treated as active")
		}
		if !hasEnabledLDAPProvider(config.LDAPConfig{Enabled: true, Providers: []config.LDAPProvider{{Enabled: true}}}) {
			t.Fatal("enabled LDAP provider was not recognized")
		}
	})
	t.Run("SAML", func(t *testing.T) {
		if hasEnabledSAMLProvider(config.SAMLConfig{Enabled: true, Providers: []config.SAMLProvider{{Enabled: false}}}) {
			t.Fatal("disabled SAML provider was treated as active")
		}
		if !hasEnabledSAMLProvider(config.SAMLConfig{Enabled: true, Providers: []config.SAMLProvider{{Enabled: true}}}) {
			t.Fatal("enabled SAML provider was not recognized")
		}
	})
}
