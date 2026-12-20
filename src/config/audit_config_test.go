package config

import "testing"

func TestDefaultAuditLogPolicy(t *testing.T) {
	policy := DefaultAuditLogConfig()
	if err := validateAuditLog(policy); err != nil {
		t.Fatalf("default policy rejected: %v", err)
	}
	if !policy.Enabled || policy.Filename != "audit.log" || policy.Format != "json" || policy.Rotate != "daily" || policy.Keep != "none" || policy.Compress != nil || !policy.Events.Authentication || !policy.Events.Security || policy.Events.TokenUsage || !policy.IncludeUserAgent {
		t.Fatalf("unexpected audit defaults: %+v", policy)
	}
}

func TestAuditCompressionInheritsGlobalUnlessOverridden(t *testing.T) {
	if EffectiveAuditLogCompression(true, nil) != true {
		t.Fatal("unset audit compression did not inherit the global true setting")
	}
	if EffectiveAuditLogCompression(false, nil) != false {
		t.Fatal("unset audit compression did not inherit the global false setting")
	}
	if EffectiveAuditLogCompression(true, boolPointer(false)) != false {
		t.Fatal("explicit audit compression false did not override the global setting")
	}
	if EffectiveAuditLogCompression(false, boolPointer(true)) != true {
		t.Fatal("explicit audit compression true did not override the global setting")
	}
}

func TestAuditPolicyRejectsInvalidStorageAndRotationValues(t *testing.T) {
	base := DefaultAuditLogConfig()
	for _, change := range []func(*AuditLogConfig){
		func(cfg *AuditLogConfig) { cfg.Filename = "../outside.log" },
		func(cfg *AuditLogConfig) { cfg.Format = "text" },
		func(cfg *AuditLogConfig) { cfg.Rotate = "daily,banana" },
		func(cfg *AuditLogConfig) { cfg.Keep = "0d" },
		func(cfg *AuditLogConfig) { cfg.Group = "bad group" },
	} {
		policy := base
		change(&policy)
		if err := validateAuditLog(policy); err == nil {
			t.Fatalf("invalid policy accepted: %+v", policy)
		}
	}
}

func TestAuditRotationAndRetentionPolicies(t *testing.T) {
	for _, value := range []string{"never", "daily", "weekly,50MB", "monthly,1GB", "50MB"} {
		if !validAuditRotation(value) {
			t.Errorf("valid rotation rejected: %s", value)
		}
	}
	for _, value := range []string{"none", "3", "30d", "12m", "forever"} {
		if !validAuditRetention(value) {
			t.Errorf("valid retention rejected: %s", value)
		}
	}
}
