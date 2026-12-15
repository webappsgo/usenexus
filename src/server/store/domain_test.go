package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestCustomDomainLifecycleAuditAndWildcardLookup(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domains.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close custom domain test database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "domain-owner", Email: "domain-owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "domain-owner")
	if err != nil {
		t.Fatal(err)
	}
	domain, err := database.CreateCustomDomain(ctx, CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "*.example.net", IsWildcard: true, VerificationToken: "verify-token"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if domain.Status != "pending" || domain.VerificationStatus != "pending" {
		t.Fatalf("new custom domain status = %+v", domain)
	}
	if count, err := database.CountCustomDomains(ctx, "user", owner.ID); err != nil || count != 1 {
		t.Fatalf("domain count = %d, %v", count, err)
	}
	listed, err := database.ListCustomDomains(ctx, "user", owner.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != domain.ID {
		t.Fatalf("listed domains = %+v, %v", listed, err)
	}
	if got, err := database.CustomDomainByName(ctx, "news.example.net"); err != nil || got.Status != "pending" {
		t.Fatalf("unverified custom domain lookup = %+v, %v", got, err)
	}
	if err := database.RecordCustomDomainCheck(ctx, domain.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordCustomDomainCheck(ctx, domain.ID, true); err != nil {
		t.Fatal(err)
	}
	resolved, err := database.CustomDomainByName(ctx, "news.example.net")
	if err != nil || resolved.ID != domain.ID || resolved.Status != "active" || resolved.VerificationStatus != "verified" {
		t.Fatalf("verified wildcard domain resolution = %+v, %v", resolved, err)
	}
	if _, err := database.CustomDomainByName(ctx, "deep.news.example.net"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("wildcard matched multiple labels: %v", err)
	}
	if err := database.SetCustomDomainStatus(ctx, domain.ID, "suspended", "abuse", "admin", "admin-1"); err != nil {
		t.Fatal(err)
	}
	if got, err := database.CustomDomainByName(ctx, "news.example.net"); err != nil || got.Status != "suspended" {
		t.Fatalf("suspended domain lookup = %+v, %v", got, err)
	}
	if err := database.DeleteCustomDomain(ctx, domain.ID, "user", owner.ID, "user", owner.ID, false); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.usersWriteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit WHERE domain_name = ?`, domain.Domain).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("custom domain audit events = %d, want create, verify, suspend, and delete", count)
	}
	var deletedDomainID sql.NullString
	if err := database.usersWriteDB.QueryRowContext(ctx, `SELECT domain_id FROM custom_domain_audit WHERE action = 'deleted' AND domain_name = ?`, domain.Domain).Scan(&deletedDomainID); err != nil {
		t.Fatal(err)
	}
	if deletedDomainID.Valid {
		t.Fatalf("deleted domain audit still references domain ID %q", deletedDomainID.String)
	}
}
