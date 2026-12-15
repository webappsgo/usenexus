package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrganizationAPITokenOwnershipAndLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "org-tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	for _, username := range []string{"token-owner-one", "token-owner-two"} {
		if err := database.CreateUser(ctx, User{Username: username, Email: username + "@example.test", PasswordHash: "hash", Verified: true}); err != nil {
			t.Fatal(err)
		}
	}
	ownerOne, err := database.UserByUsername(ctx, "token-owner-one")
	if err != nil {
		t.Fatal(err)
	}
	ownerTwo, err := database.UserByUsername(ctx, "token-owner-two")
	if err != nil {
		t.Fatal(err)
	}
	orgOne, err := database.CreateOrganization(ctx, Organization{Slug: "token-team-one", Name: "Token Team One"}, ownerOne.ID)
	if err != nil {
		t.Fatal(err)
	}
	orgTwo, err := database.CreateOrganization(ctx, Organization{Slug: "token-team-two", Name: "Token Team Two"}, ownerTwo.ID)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	created := OrganizationAPIToken{OrgID: orgOne.ID, Name: "automation", TokenHash: "sha256-hash", TokenPrefix: "org_abcd", TokenLast4: "wxyz", Scope: "global", ExpiresAt: &expires}
	created.ID, err = database.CreateOrganizationAPIToken(ctx, created)
	if err != nil {
		t.Fatal(err)
	}
	lookedUp, err := database.OrganizationAPITokenByHash(ctx, created.TokenHash, time.Now())
	if err != nil || lookedUp.OrgID != orgOne.ID || lookedUp.OrgSlug != orgOne.Slug || lookedUp.Scope != "global" {
		t.Fatalf("token lookup = %+v, %v", lookedUp, err)
	}
	if _, err := database.OrganizationAPITokenByHash(ctx, created.TokenHash, expires.Add(time.Second)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("expired organization token was accepted")
	}
	if _, err := database.OrganizationAPITokenByID(ctx, orgTwo.ID, created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-organization token lookup error = %v", err)
	}
	if tokens, err := database.ListOrganizationAPITokens(ctx, orgTwo.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("other organization's tokens = %+v, %v", tokens, err)
	}
	if err := database.RotateOrganizationAPIToken(ctx, orgTwo.ID, created.ID, "replacement-hash", "org_ijkl", "mnop"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-organization rotation error = %v", err)
	}
	if err := database.TouchOrganizationAPIToken(ctx, created.TokenHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := database.RevokeOrganizationAPIToken(ctx, orgTwo.ID, created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-organization revoke error = %v", err)
	}
	if _, err := database.OrganizationAPITokenByHash(ctx, created.TokenHash, time.Now()); err != nil {
		t.Fatalf("other organization revoked token: %v", err)
	}
	if err := database.RotateOrganizationAPIToken(ctx, orgOne.ID, created.ID, "replacement-hash", "org_ijkl", "mnop"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.OrganizationAPITokenByHash(ctx, created.TokenHash, time.Now()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("rotated organization token remained valid: %v", err)
	}
	if token, err := database.OrganizationAPITokenByHash(ctx, "replacement-hash", time.Now()); err != nil || token.TokenLast4 != "mnop" {
		t.Fatalf("rotated organization token metadata = %+v, %v", token, err)
	}
	if err := database.RevokeOrganizationAPIToken(ctx, orgOne.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.OrganizationAPITokenByHash(ctx, "replacement-hash", time.Now()); err == nil {
		t.Fatal("revoked organization token remained valid")
	}
}
