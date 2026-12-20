package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestOverlayHealthStatusAndUptimeFormatting(t *testing.T) {
	for state, want := range map[string]string{
		"starting": "starting", "building": "starting", "healthy": "healthy", "running": "healthy",
		"unavailable": "unavailable", "error": "unavailable", "disabled": "disabled", "unknown": "disabled",
	} {
		if got := overlayHealthStatus(state); got != want {
			t.Errorf("overlayHealthStatus(%q) = %q, want %q", state, got, want)
		}
	}
	for value, want := range map[time.Duration]string{
		-1: "0 minutes", 0: "0 minutes", 30 * time.Second: "0 minutes",
		time.Minute: "1 minutes", time.Hour + 2*time.Minute: "1 hours 2 minutes",
		25*time.Hour + 3*time.Minute: "1 days 1 hours 3 minutes",
	} {
		if got := formatHealthUptime(value); got != want {
			t.Errorf("formatHealthUptime(%s) = %q, want %q", value, got, want)
		}
	}
}

func TestConfigurationMigrationConflictDegradesHealth(t *testing.T) {
	cfg := config.Default()
	cfg.Warnings = []string{"configuration health degraded: conflicting legacy DNS provider aliases were preserved"}
	app := New(cfg, nil, nil, "", "", nil)
	app.healthRegistry.set("scheduler", "ok")
	app.healthRegistry.refresh(context.Background())
	response := app.buildHealthResponse()
	if response.Status != "degraded" {
		t.Fatalf("health status = %q, want degraded", response.Status)
	}
	if response.Checks.values["configuration"] != "degraded" {
		t.Fatalf("configuration check = %q, want degraded", response.Checks.values["configuration"])
	}
	if len(response.DegradedReasons) != 1 || response.DegradedReasons[0] != "legacy_dns_provider_conflict" {
		t.Fatalf("degraded reasons = %v", response.DegradedReasons)
	}
}

func TestHealthModeIncludesDebugFlag(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Mode = "development"
	cfg.Server.DebugEnabled = true
	app := New(cfg, nil, nil, "", "", nil)
	if got := app.buildHealthResponse().Mode; got != "development [debugging]" {
		t.Fatalf("health mode = %q, want development [debugging]", got)
	}
}

func TestHealthRegistrySkipsMissingChecksAndOrdersUnregisteredValues(t *testing.T) {
	registry := newHealthRegistry()
	registry.register("cache", false, func(context.Context) string { return "invalid" })
	registry.register("cache", true, func(context.Context) string { return "ok" })
	registry.register("optional", false, nil)
	registry.set("external", "unexpected")
	registry.refresh(context.Background())
	values, status := registry.snapshot(nil)
	if status != "degraded" || values["cache"] != "error" || values["external"] != "error" {
		t.Fatalf("normalized health snapshot = %#v, %q", values, status)
	}
	if _, exists := values["optional"]; exists {
		t.Fatal("nil health check produced a result")
	}
	encoded, err := json.Marshal(orderedHealthChecks{values: map[string]string{"zeta": "ok", "alpha": "degraded", "database": "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"database":"ok","alpha":"degraded","zeta":"ok"}` {
		t.Fatalf("unregistered health checks were not sorted: %s", encoded)
	}
}
