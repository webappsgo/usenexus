package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestComplianceSchemaMigrationPersistsReportAndBreach(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "db")
	db, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.CreateComplianceReport(ctx, ComplianceReport{ID: "report-id", Standard: "gdpr", Status: "queued", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateComplianceBreach(ctx, ComplianceBreach{ID: "breach-id", OccurredAt: now, DiscoveredAt: now, Categories: []string{"access"}, AffectedCount: 2, Description: "incident", Status: "detected", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close compliance database: %v", err)
		}
	}()
	report, err := db.ComplianceReportByID(ctx, "report-id")
	if err != nil || report.Status != "queued" {
		t.Fatalf("report after reopen = %+v, %v", report, err)
	}
	breach, err := db.ComplianceBreachByID(ctx, "breach-id")
	if err != nil || len(breach.Categories) != 1 || breach.Categories[0] != "access" {
		t.Fatalf("breach after reopen = %+v, %v", breach, err)
	}
	if _, err := db.ComplianceReportByID(ctx, "absent"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing report error = %v", err)
	}
}

func TestSecurityBreachPersistsLifecycleAndTimeline(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "security-breach-db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close security breach database: %v", err)
		}
	}()
	now := time.Now().UTC().Truncate(time.Second)
	item := SecurityBreach{ID: "security-breach-id", Status: "detected", Severity: "high", Type: "unauthorized_access", Summary: "Unexpected access", Description: "Details", DetectedAt: now, DetectedBy: "operator", DetectionMethod: "manual", AffectedData: []string{"credentials"}, AffectedUsers: 2, Compliance: []string{"gdpr"}, NotifyDeadline: now.Add(24 * time.Hour)}
	first := BreachEvent{ID: "breach-event-detected", Type: "detected", Description: "Reported", Actor: "operator", CreatedAt: now}
	if err := db.CreateSecurityBreach(ctx, item, first); err != nil {
		t.Fatal(err)
	}
	containedAt := now.Add(time.Minute)
	item.Status = "contained"
	item.ContainedAt = &containedAt
	second := BreachEvent{ID: "breach-event-contained", Type: "contain", Description: "Contained", Actor: "operator", CreatedAt: containedAt}
	if err := db.UpdateSecurityBreach(ctx, item, second); err != nil {
		t.Fatal(err)
	}
	got, err := db.SecurityBreachByID(ctx, item.ID)
	if err != nil || got.Status != "contained" || got.ContainedAt == nil || len(got.Timeline) != 2 || got.Timeline[1].Type != "contain" {
		t.Fatalf("stored breach = %+v, %v", got, err)
	}
	items, err := db.ListSecurityBreaches(ctx)
	if err != nil || len(items) != 1 || items[0].ID != item.ID {
		t.Fatalf("breach list = %+v, %v", items, err)
	}
}
