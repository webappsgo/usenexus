package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrganizationAuditStorageIsolatedAndRetained(t *testing.T) {
	ctx := context.Background()
	data, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close organization audit store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, item := range []struct {
		orgID string
		id    string
		actor string
	}{
		{orgID: "org-alpha", id: "event-alpha", actor: "alice"},
		{orgID: "org-beta", id: "event-beta", actor: "bob"},
	} {
		if err := data.AppendOrganizationAudit(ctx, item.orgID, OrganizationAuditEvent{ID: item.id, Event: "org.member_joined", Actor: item.actor, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	filter := OrganizationAuditFilter{Limit: 20}
	alpha, alphaCount, err := data.ListOrganizationAudit(ctx, "org-alpha", filter)
	if err != nil || alphaCount != 1 || len(alpha) != 1 || alpha[0].Actor != "alice" {
		t.Fatalf("alpha audit entries = %+v, count %d, err %v", alpha, alphaCount, err)
	}
	beta, betaCount, err := data.ListOrganizationAudit(ctx, "org-beta", filter)
	if err != nil || betaCount != 1 || len(beta) != 1 || beta[0].Actor != "bob" {
		t.Fatalf("beta audit entries = %+v, count %d, err %v", beta, betaCount, err)
	}
	if retention, err := data.OrganizationAuditRetention(ctx, "org-alpha"); err != nil || retention != defaultOrganizationAuditRetentionDays {
		t.Fatalf("default retention = %d, err %v", retention, err)
	}
	if err := data.SetOrganizationAuditRetention(ctx, "org-alpha", 89); err == nil {
		t.Fatal("retention below 90 days was accepted")
	}
	if err := data.SetOrganizationAuditRetention(ctx, "org-alpha", 90); err != nil {
		t.Fatal(err)
	}
	if retention, err := data.OrganizationAuditRetention(ctx, "org-alpha"); err != nil || retention != 90 {
		t.Fatalf("updated retention = %d, err %v", retention, err)
	}
	if err := data.AppendOrganizationAudit(ctx, "org-alpha", OrganizationAuditEvent{ID: "old-event", Event: "org.member_left", Actor: "alice", CreatedAt: now.Add(-91 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := data.PruneOrganizationAudit(ctx, "org-alpha", now); err != nil {
		t.Fatal(err)
	}
	alpha, alphaCount, err = data.ListOrganizationAudit(ctx, "org-alpha", filter)
	if err != nil || alphaCount != 1 || len(alpha) != 1 || alpha[0].ID != "event-alpha" {
		t.Fatalf("retained audit entries = %+v, count %d, err %v", alpha, alphaCount, err)
	}
	if err := data.CreateOrganizationAuditExport(ctx, "org-alpha", OrganizationAuditExport{ID: "export-one", Format: "json", Payload: []byte(`{"events":[]}`), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	export, err := data.OrganizationAuditExport(ctx, "org-alpha", "export-one")
	if err != nil || string(export.Payload) != `{"events":[]}` {
		t.Fatalf("audit export = %+v, err %v", export, err)
	}
	if err := data.PruneOrganizationAudit(ctx, "org-alpha", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := data.OrganizationAuditExport(ctx, "org-alpha", "export-one"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired export error = %v", err)
	}
}
