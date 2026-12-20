package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestParseByteSizeSupportsHumanReadableUnits(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{value: "20GB", want: 20 << 30},
		{value: "1 MB", want: 1 << 20},
		{value: "4G", want: 4 << 30},
		{value: "4096", want: 4096},
	} {
		got, err := ParseByteSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	for _, value := range []string{"", "0", "-1", "1PB", "18446744073709551615TB"} {
		if _, err := ParseByteSize(value); err == nil {
			t.Errorf("ParseByteSize(%q) accepted an invalid size", value)
		}
	}
}

func TestLoadMergesOrderedDropInsRecursively(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  restore:\n    max_files: 10\nscheduler:\n  timezone: UTC\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-maintenance.yml"), []byte("server:\n  restore:\n    max_files: 20\n    max_path_length: 2048\nscheduler:\n  timezone: America/Chicago\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-local.yaml"), []byte("server:\n  restore:\n    max_files: 30\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "99-invalid.yml"), []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, ".ignored.yml"), []byte("server:\n  restore:\n    max_files: 99\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore.MaxFiles != 30 || cfg.Server.Restore.MaxPathLength != 2048 || cfg.Scheduler.Timezone != "America/Chicago" {
		t.Fatalf("drop-ins did not merge by sorted file order and nested keys: restore=%+v scheduler=%+v", cfg.Server.Restore, cfg.Scheduler)
	}
	if len(cfg.Warnings) == 0 {
		t.Fatal("invalid drop-in did not produce a warning")
	}
}

func TestLoadMigratesGenericLegacyServerLayoutInPlace(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	original := "restore:\n  max_files: 12\nserver:\n  port: 8081\n  restore:\n    max_files: 7\n  web:\n    cache:\n      static:\n        max:\n          # retain this comment\n          age: 300\n  branding:\n    content:\n      about:\n        body:\n          default: About text\n"
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Port != 8081 || loaded.Server.Restore.MaxFiles != 12 {
		t.Fatalf("legacy server layout or canonical precedence mismatch: port=%d restore=%+v", loaded.Server.Port, loaded.Server.Restore)
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# retain this comment", "max_age: 300", "body:\n        default: About text", "server:\n  port: 8081"} {
		if !strings.Contains(string(updated), expected) {
			t.Errorf("migrated configuration does not contain %q:\n%s", expected, updated)
		}
	}
	if strings.Contains(string(updated), "server:\n  port: 8081\n  restore:") {
		t.Fatalf("legacy section remains nested under server: %s", updated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("generic legacy source backup mismatch: %v", err)
	}
}

func TestLoadMigratesGenericLegacyDropInBeforeLayerMerge(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dropInDir, "10-legacy.yml")
	legacy := "# old layer\nserver:\n  restore:\n    max_files: 20\n"
	if err := os.WriteFile(legacyPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-current.yml"), []byte("restore:\n  max_files: 30\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Restore.MaxFiles != 30 {
		t.Fatalf("ordered drop-in canonical value = %d, want 30", loaded.Server.Restore.MaxFiles)
	}
	updated, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "server:") || !strings.Contains(string(updated), "restore:") {
		t.Fatalf("legacy drop-in was not migrated to the canonical root: %s", updated)
	}
	backup, err := os.ReadFile(legacyPath + ".bak")
	if err != nil || string(backup) != legacy {
		t.Fatalf("legacy drop-in backup mismatch: %v", err)
	}
}

func TestLegacyServerLayoutPreservesUnlistedKeysInsideKnownSections(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	original := "server:\n  restore:\n    max_files: 7\n    unsupported_option: keep-me\n"
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Restore.MaxFiles != 7 {
		t.Fatalf("known legacy value was not migrated: max_files=%d", loaded.Server.Restore.MaxFiles)
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "restore:\n  max_files: 7\n  unsupported_option: keep-me") {
		t.Fatalf("legacy migration did not preserve the known and unlisted values:\n%s", updated)
	}
	if warningCount := strings.Count(strings.Join(loaded.Warnings, "\n"), "server.restore.unsupported_option"); warningCount != 1 {
		t.Fatalf("unlisted legacy key warning count = %d, want one; warnings=%v", warningCount, loaded.Warnings)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("legacy backup differs from the original: %v", err)
	}
}

func TestLoadMigratesLegacyLokiTokenToPushSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	original := "metrics:\n  loki:\n    token: legacy-push-token\n"
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Logs.Remote.Loki.Auth.BearerToken; got != "legacy-push-token" {
		t.Fatalf("legacy Loki token = %q, want legacy-push-token", got)
	}
	if got := loaded.Server.Metrics.Auth.Tokens["loki"]; got == "" {
		t.Fatal("Loki pull token was not generated")
	}

	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "legacy-push-token") || strings.Contains(string(updated), "token:") {
		t.Fatalf("legacy Loki token remains in server configuration: %s", updated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("legacy Loki source backup mismatch: %q, %v", backup, err)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "push: legacy-push-token") || !strings.Contains(string(secrets), "pull:") {
		t.Fatalf("Loki push and generated pull tokens were not stored separately: %s", secrets)
	}
}

func TestLoadLegacyLokiTokenYieldsToCanonicalPushSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	original := "metrics:\n  loki:\n    token: legacy-push-token\n"
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("metrics:\n  loki:\n    token:\n      push: canonical-push-token\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Logs.Remote.Loki.Auth.BearerToken; got != "canonical-push-token" {
		t.Fatalf("canonical Loki push token = %q, want canonical-push-token", got)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "legacy-push-token") {
		t.Fatalf("legacy Loki token replaced canonical secret: %s", secrets)
	}
}

func TestLoadMigratesLegacyAuthenticationTTLsToUserSettings(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	original := "server:\n  auth:\n    email_verify_ttl: 24h\n    password_reset_ttl: 2h\n"
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Users.Registration.EmailVerifyTTL != "24h" || loaded.Users.PasswordResetTTL != "2h" {
		t.Fatalf("legacy TTL settings were not applied: verify=%q reset=%q", loaded.Users.Registration.EmailVerifyTTL, loaded.Users.PasswordResetTTL)
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "server:\n  auth:") || !strings.Contains(string(updated), "email_verify_ttl: 24h") || !strings.Contains(string(updated), "password_reset_ttl: 2h") {
		t.Fatalf("legacy TTL settings were not rewritten to user paths: %s", updated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != original {
		t.Fatalf("legacy TTL backup mismatch: %q, %v", backup, err)
	}
}

func TestLoadLegacyAuthenticationTTLsKeepCanonicalUserValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "auth:\n  password_reset_ttl: 2h\nserver:\n  auth:\n    email_verify_ttl: 24h\nuser:\n  password_reset_ttl: 3h\n  registration:\n    email_verify_ttl: 72h\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Users.PasswordResetTTL != "3h" || loaded.Users.Registration.EmailVerifyTTL != "72h" {
		t.Fatalf("legacy authentication TTLs overrode canonical values: %+v", loaded.Users)
	}
}

func TestLoadMergesCanonicalTopLevelSectionsAndDropIns(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "db:\n  driver: postgres\ncache:\n  type: redis\nserver:\n  database:\n    driver: sqlite\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-local.yml"), []byte("db:\n  driver: mysql\ncache:\n  type: valkey\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Database.Driver != "mysql" || loaded.Server.Cache.Type != "valkey" {
		t.Fatalf("canonical configuration layers were not merged: database=%q cache=%q", loaded.Server.Database.Driver, loaded.Server.Cache.Type)
	}
}

func TestLoadAcceptsCanonicalProxyKeysInBaseAndDropIn(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "proxy:\n  trusted: [192.0.2.1/32]\n  ip_header: X-Real-IP\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-proxy.yml"), []byte("proxy:\n  trusted: [2001:db8::1/128]\n  ip_header: X-Forwarded-For\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.TrustedProxies.ClientIPHeader != "X-Real-IP" || len(loaded.Server.TrustedProxies.Additional) != 1 || loaded.Server.TrustedProxies.Additional[0] != "192.0.2.1/32" {
		t.Fatalf("canonical proxy settings were not merged: %+v", loaded.Server.TrustedProxies)
	}
	for _, warning := range loaded.Warnings {
		if strings.Contains(warning, "unknown configuration key") && strings.Contains(warning, "proxy.") {
			t.Errorf("canonical proxy key was reported unknown: %s", warning)
		}
	}
}

func TestLoadMigratesLegacySchedulerLogCompression(t *testing.T) {
	for _, test := range []struct {
		name       string
		base       string
		dropIn     string
		wantGlobal bool
	}{
		{name: "legacy value becomes global default", base: "scheduler:\n  log_rotation:\n    compress: true\n", wantGlobal: true},
		{name: "canonical audit override is independent", base: "scheduler:\n  log_rotation:\n    compress: true\nlog:\n  audit:\n    compress: false\n", wantGlobal: true},
		{name: "higher layer global value wins", base: "scheduler:\n  log_rotation:\n    compress: true\n", dropIn: "log:\n  compress: false\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			configPath := filepath.Join(directory, "server.yml")
			if err := os.WriteFile(configPath, []byte(test.base), 0600); err != nil {
				t.Fatal(err)
			}
			var dropInPath string
			if test.dropIn != "" {
				dropInDir := filepath.Join(directory, "server.d")
				if err := os.Mkdir(dropInDir, 0700); err != nil {
					t.Fatal(err)
				}
				dropInPath = filepath.Join(dropInDir, "10-logging.yml")
				if err := os.WriteFile(dropInPath, []byte(test.dropIn), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := Load(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Server.Logs.Defaults.Compress != test.wantGlobal {
				baseAfter, _ := os.ReadFile(configPath)
				var dropInAfter []byte
				if dropInPath != "" {
					dropInAfter, _ = os.ReadFile(dropInPath)
				}
				t.Fatalf("global log compression = %t; want %t; base=%s; drop-in=%s", loaded.Server.Logs.Defaults.Compress, test.wantGlobal, baseAfter, dropInAfter)
			}
			migrated, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(migrated), "log_rotation:") {
				t.Fatalf("legacy setting remains in base file: %s", migrated)
			}
			backup, err := os.ReadFile(configPath + ".bak")
			if err != nil || string(backup) != test.base {
				t.Fatalf("legacy source backup mismatch: %v", err)
			}
			if dropInPath != "" {
				migratedDropIn, err := os.ReadFile(dropInPath)
				if err != nil || strings.Contains(string(migratedDropIn), "log_rotation:") {
					t.Fatalf("legacy setting remains in source drop-in: %s (%v)", migratedDropIn, err)
				}
			}
		})
	}
}

func TestLoadMigratesLegacyLoggingInPlaceWithCanonicalPrecedence(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "# preserve this comment\nserver:\n  logging:\n    level: debug\n    access_format: apache\n    access:\n      rotate: daily\nlog:\n  level: warn\n  access:\n    type: apache\n    rotate: weekly\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "10-logging.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  logging:\n    level: error\n    server:\n      format: json\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Logs.Level != "error" || loaded.Server.Logs.Access.Format != "apache" || loaded.Server.Logs.Access.Rotate != "weekly" || loaded.Server.Logs.Server.Format != "json" {
		t.Fatalf("legacy logging migration did not preserve canonical and layer values: %+v", loaded.Server.Logs)
	}
	for _, path := range []string{configPath, dropInPath} {
		migrated, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(migrated), "logging:") {
			t.Errorf("legacy logging subtree remains in %s: %s", path, migrated)
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil {
			t.Fatalf("migration backup for %s: %v", path, err)
		}
		original := base
		if path == dropInPath {
			original = "server:\n  logging:\n    level: error\n    server:\n      format: json\n"
		}
		if string(backup) != original {
			t.Errorf("migration backup for %s was not byte-for-byte", path)
		}
	}
	migratedBase, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migratedBase), "# preserve this comment") {
		t.Fatal("legacy migration did not preserve the source comment")
	}
}

func TestLoadMigratesLegacySchedulesAndBacksUpUnknownValues(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  schedule:\n    ip_block_cleanup: '@every 3m'\n    session_cleanup: '@hourly'\n    unknown_task: '@daily'\n    geoip_update: not-a-schedule\nscheduler:\n  session_cleanup:\n    schedule: '@every 15m'\n    enabled: false\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Scheduler.Tasks["ip_block_cleanup"].Schedule; got != "@every 3m" {
		t.Fatalf("legacy schedule = %q, want exact value @every 3m", got)
	}
	if got := loaded.Scheduler.Tasks["session_cleanup"].Schedule; got != "@every 15m" {
		t.Fatalf("canonical schedule was overwritten by legacy value: %q", got)
	}
	warnings := strings.Join(loaded.Warnings, "\n")
	if strings.Count(warnings, "legacy scheduler values with unknown task IDs or invalid schedules") != 1 || !strings.Contains(warnings, "unknown_task") || !strings.Contains(warnings, "geoip_update") {
		t.Fatalf("unknown and malformed legacy schedules did not produce one identifying warning: %v", loaded.Warnings)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "  schedule:\n") {
		t.Fatalf("legacy schedule map remains after migration: %s", migrated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy schedule backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMigratesLegacyServerWebAndCookieConsent(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  web:\n    cors: legacy-cors\n    robots:\n      allow: [/legacy]\n    cookie_consent:\n      message: legacy message\n      policy_url: /legacy-policy\n      enabled: true\n      future_option: preserve-me\n  privacy:\n    consent:\n      message: canonical message\nweb:\n  cors: '*'\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Web.CORS != "*" || loaded.Web.Robots.Allow[0] != "/legacy" {
		t.Fatalf("legacy server.web values did not migrate with canonical precedence: web=%+v", loaded.Web)
	}
	if loaded.Server.Privacy.Consent.Message != "canonical message" || loaded.Server.Privacy.Consent.Policy.URL != "/legacy-policy" {
		t.Fatalf("legacy cookie-consent values did not migrate with canonical precedence: %+v", loaded.Server.Privacy.Consent)
	}
	warnings := strings.Join(loaded.Warnings, "\n")
	if strings.Count(warnings, "unknown legacy cookie-consent settings were preserved") != 1 || !strings.Contains(warnings, "future_option") {
		t.Fatalf("unknown cookie-consent option was not preserved with one warning: %v", loaded.Warnings)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "message: legacy message") || strings.Contains(string(migrated), "policy_url:") || strings.Contains(string(migrated), "enabled: true") || !strings.Contains(string(migrated), "future_option: preserve-me") {
		t.Fatalf("legacy cookie-consent migration changed the wrong source keys: %s", migrated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy server.web backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMigratesLegacyRootDatabaseInPlace(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "# keep database settings here\nserver:\n  database:\n    driver: sqlite\n    host: canonical-host\ndatabase:\n  type: postgres\n  primary:\n    host: legacy-host\n    port: 5432\n    name: legacy-db\n    username: legacy-user\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	database := loaded.Server.Database
	if database.Driver != "sqlite" || database.Host != "canonical-host" || database.Port != 5432 || database.Name != "legacy-db" || database.Username != "legacy-user" {
		t.Fatalf("legacy root database migration lost canonical or legacy fields: %+v", database)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "\ndatabase:") || !strings.Contains(string(migrated), "\ndb:\n") || !strings.Contains(string(migrated), "driver: sqlite") || !strings.Contains(string(migrated), "host: canonical-host") || !strings.Contains(string(migrated), "port: 5432") {
		t.Fatalf("legacy database keys were not rewritten into canonical db: %s", migrated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy root database backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMigratesLegacySecurityAliasesInPlace(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  security:\n    hsts:\n      enabled: true\n      max_age_seconds: 120\n    nel:\n      sample_rate: 0.25\n    headers:\n      clear_site_data:\n        execution_contexts: true\n      x_frame_options: legacy-value\n    csrf:\n      secure: false\n  security_headers:\n    hsts: true\n    hsts_max_age: 600\n    x_content_type_options: legacy-value\nweb:\n  hsts:\n    enabled: false\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Web.HSTS.Enabled || loaded.Web.HSTS.MaxAgeSeconds != 120 || loaded.Web.Headers.NEL.SampleRate != 0.25 || !loaded.Web.Headers.ClearSiteData.ExecutionContexts || loaded.Server.CSRF.Secure != "false" {
		t.Fatalf("migrated security config was not decoded: web=%+v", loaded.Web)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	checks := map[string]string{
		"web.hsts.enabled":                               "false",
		"web.hsts.max_age_seconds":                       "120",
		"web.headers.nel.sample_rate":                    "0.25",
		"web.headers.clear_site_data.execution_contexts": "true",
		"web.csrf.secure":                                "false",
	}
	for path, want := range checks {
		if got := legacyYAMLNodeAtPath(root, strings.Split(path, ".")); got == nil || got.Value != want {
			t.Errorf("migrated %s = %v; want %q", path, got, want)
		}
	}
	for _, path := range []string{"server.security.hsts", "server.security.nel", "server.security.headers.x_frame_options", "server.security.csrf", "server.security_headers", "server.web"} {
		if got := legacyYAMLNodeAtPath(root, strings.Split(path, ".")); got != nil {
			t.Errorf("legacy security path %s remains after migration", path)
		}
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy security backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMigratesLegacySEOAndBrandingAliasesInPlace(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  seo:\n    default_title: Legacy title\n    default_description: Legacy description\n    enabled: false\n    opengraph:\n      image: /legacy.png\n      description: remove-me\n    twitter:\n      site: '@legacy'\n    sitemap:\n      enabled: false\n      max_urls: 100\n    feed:\n      enabled: false\n      max_items: 25\n  branding:\n    title: ''\n    description: Existing description\n    logo_url: /legacy-logo.svg\n    favicon_url: /legacy-icon.svg\n    primary_color: '#123456'\n    footer_text: 'Old <footer> & text'\n    theme_color: '#ffffff'\n    source_code_url: https://example.test/source\nweb:\n  favicon_url: /older-icon.svg\n  ui:\n    logo: /older-logo.svg\n  footer:\n    custom_html: '<b>Legacy HTML</b>'\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Branding.Title != "Legacy title" || loaded.Server.Branding.Description != "Existing description" || loaded.Server.Branding.Logo != "/legacy-logo.svg" || loaded.Server.Branding.Favicon != "/legacy-icon.svg" || loaded.Web.UI.Accent != "#123456" {
		t.Fatalf("legacy branding values did not migrate with canonical precedence: branding=%+v web=%+v", loaded.Server.Branding, loaded.Web)
	}
	if loaded.Server.SEO.OGImage != "/legacy.png" || loaded.Server.SEO.TwitterHandle != "@legacy" {
		t.Fatalf("legacy SEO values did not migrate: %+v", loaded.Server.SEO)
	}
	footer := loaded.Server.Branding.Content.Footer
	if footer.Format != "html" || footer.Body["default"] != "<p>Old &lt;footer&gt; &amp; text</p>" {
		t.Fatalf("legacy footer text was not safely migrated: %+v", footer)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for _, path := range []string{
		"server.seo.default_title", "server.seo.default_description", "server.seo.enabled",
		"server.seo.opengraph.image", "server.seo.opengraph.description", "server.seo.twitter.site",
		"server.seo.sitemap.enabled", "server.seo.feed.enabled", "server.branding.logo_url",
		"server.branding.favicon_url", "server.branding.primary_color", "server.branding.footer_text",
		"server.branding.theme_color", "server.branding.source_code_url", "web.favicon_url", "web.ui.logo",
		"web.footer",
	} {
		if got := legacyYAMLNodeAtPath(root, strings.Split(path, ".")); got != nil {
			t.Errorf("legacy path %s remains after migration", path)
		}
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy SEO/branding backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMigratesLegacyLabelsAndAdministratorContactToCanonicalRoot(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  title: Legacy title\n  description: Legacy description\n  admin:\n    email: admin@example.test\n    path: /manage\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err != nil {
		t.Fatal(err)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"branding.title":       "Legacy title",
		"branding.description": "Legacy description",
		"contact.admin.email":  "admin@example.test",
		"server.admin_path":    "/manage",
	} {
		got := legacyYAMLNodeAtPath(root, strings.Split(path, "."))
		if got == nil || got.Value != want {
			t.Errorf("migrated %s = %v; want %q", path, got, want)
		}
	}
	for _, path := range []string{"server.title", "server.description", "server.admin"} {
		if got := legacyYAMLNodeAtPath(root, strings.Split(path, ".")); got != nil {
			t.Errorf("legacy path %s remains after migration", path)
		}
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("legacy settings backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadLegacyLabelsRespectCanonicalRootValuesAcrossLayers(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "branding:\n  title: Canonical title\n  description: Canonical description\ncontact:\n  admin:\n    email: canonical@example.test\nserver:\n  admin_path: /canonical-admin\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "10-legacy-labels.yml")
	legacy := "server:\n  title: Legacy title\n  description: Legacy description\n  admin:\n    email: legacy@example.test\n    path: /legacy-admin\n"
	if err := os.WriteFile(dropInPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Branding.Title != "Canonical title" || loaded.Server.Branding.Description != "Canonical description" || loaded.Server.Contact.Admin.Email != "canonical@example.test" || loaded.Server.AdminPath != "canonical-admin" {
		t.Fatalf("legacy drop-in replaced canonical values: branding=%+v contact=%+v admin_path=%q", loaded.Server.Branding, loaded.Server.Contact, loaded.Server.AdminPath)
	}
	migrated, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, legacyPath := range []string{"server.title", "server.description", "server.admin"} {
		var document yaml.Node
		if err := yaml.Unmarshal(migrated, &document); err != nil {
			t.Fatal(err)
		}
		if legacyYAMLNodeAtPath(document.Content[0], strings.Split(legacyPath, ".")) != nil {
			t.Errorf("legacy path %s remains in drop-in: %s", legacyPath, migrated)
		}
	}
}

func TestLoadRemovesObsoleteSettingsInPlace(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  privacy:\n    content:\n      terms: old terms\n    consent:\n      message: Keep this current setting\n  mcp: {enabled: true}\n  rate_limit:\n    enabled: true\n    requests: 500\n    window: 60\n    read: {requests: 6, window: 30}\n  scheduler:\n    enabled: false\n    tasks:\n      session_cleanup: {schedule: '@every 15m', enabled: true}\n  maintenance_mode: true\n  i18n: {auto_detect: true, rtl_languages: [ar], show_selector: true, translations_dir: old}\n  geoip: {enabled: true, dir: old, databases: [old.mmdb], country_mode: false}\n  database:\n    sqlite: {path: old.db}\n    cache: {enabled: true, offline_mode: true}\n  metrics: {endpoint: /old-metrics}\n  notifications: {email_enabled: true, webhook_enabled: true, retention_days: 30}\n  secret_key: old-secret\nweb:\n  llms: {enabled: true}\n  permissions_policy: legacy\n  honor_dnt: true\n  robots:\n    ai_bots: false\n    allow: [/example]\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	merged, _, err := mergeDropIns(filepath.Join(directory, "diagnostic.yml"), []byte(base))
	if err != nil {
		t.Fatal(err)
	}
	candidate := Default()
	if err := yaml.Unmarshal(merged, &candidate); err != nil {
		t.Fatal(err)
	}
	if err := candidate.Validate(); err != nil {
		t.Fatalf("migrated obsolete-settings configuration is invalid: %v", err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Privacy.Consent.Message != "Keep this current setting" || loaded.Server.RateLimit.Read.Requests != 6 {
		t.Fatalf("obsolete-setting migration caused configuration fallback: warnings=%v config=%+v", loaded.Warnings, loaded.Server)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatal(err)
	}
	root := document.Content[0]
	for _, path := range legacyRemovedSettingPaths() {
		if got := legacyYAMLNodeAtPath(root, path); got != nil {
			t.Errorf("obsolete setting %s remains after migration", strings.Join(path, "."))
		}
	}
	if got := legacyYAMLNodeAtPath(root, []string{"privacy", "consent", "message"}); got == nil || got.Value != "Keep this current setting" {
		t.Fatal("removing obsolete privacy content changed current consent settings")
	}
	if got := legacyYAMLNodeAtPath(root, []string{"limit", "read", "requests"}); got == nil || got.Value != "6" {
		t.Fatal("removing flat rate-limit settings changed current per-class settings")
	}
	if got := legacyYAMLNodeAtPath(root, []string{"web", "robots", "allow"}); got == nil || len(got.Content) != 1 || got.Content[0].Value != "/example" {
		t.Fatal("removing obsolete robots settings changed the current allow list")
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != base {
		t.Fatalf("obsolete-settings backup was not byte-for-byte: %s", backup)
	}
}

func TestLoadMalformedDropInRetainsLastGoodCopy(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  restore:\n    max_files: 10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "maintenance.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  restore:\n    max_files: 55\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil || loaded.Server.Restore.MaxFiles != 55 {
		t.Fatalf("initial drop-in load = %d, error %v", loaded.Server.Restore.MaxFiles, err)
	}
	if err := os.WriteFile(dropInPath, []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil || loaded.Server.Restore.MaxFiles != 55 || len(loaded.Warnings) == 0 {
		t.Fatalf("malformed drop-in did not preserve last good values: max_files=%d warnings=%v error=%v", loaded.Server.Restore.MaxFiles, loaded.Warnings, err)
	}
}

func TestLoadMissingBaseUsesAvailableDropIns(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "maintenance.yml"), []byte("server:\n  restore:\n    max_files: 77\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil || loaded.Server.Restore.MaxFiles != 77 || len(loaded.Warnings) == 0 {
		t.Fatalf("missing base did not keep defaults and apply drop-ins: max_files=%d warnings=%v error=%v", loaded.Server.Restore.MaxFiles, loaded.Warnings, err)
	}
}

func TestLoadRejectsUnusableDropInDirectory(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.d"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err == nil || !strings.Contains(err.Error(), "drop-ins") {
		t.Fatalf("unusable configuration directory error = %v, want a drop-in directory error", err)
	}
}

func TestLoadDropInNullResetsToDefault(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  restore:\n    max_files: 10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "maintenance.yml"), []byte("server:\n  restore:\n    max_files: null\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore.MaxFiles != Default().Server.Restore.MaxFiles {
		t.Fatalf("null did not restore the default max_files: %d", cfg.Server.Restore.MaxFiles)
	}
}

func TestLoadBaseNullResetsToDefaultAndWarns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  restore:\n    max_files: null\n    max_path_length: 2048\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Restore.MaxFiles != Default().Server.Restore.MaxFiles || loaded.Server.Restore.MaxPathLength != 2048 {
		t.Fatalf("base null did not reset only max_files: restore=%+v", loaded.Server.Restore)
	}
	warning := strings.Join(loaded.Warnings, "\n")
	if !strings.Contains(warning, "server.restore.max_files") || !strings.Contains(warning, ":3 ") {
		t.Fatalf("base null warning omitted line and dotted key: %v", loaded.Warnings)
	}
}

func TestLoadDropInReadsSymlinkOutsideDirectoryWithoutChangingTarget(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  restore:\n    max_files: 10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(directory, "external.yml")
	if err := os.WriteFile(external, []byte("server:\n  restore:\n    max_files: 20\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropInDir, "maintenance.yml")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore.MaxFiles != 20 {
		t.Fatalf("outside symlink was not read: max_files=%d warnings=%v", cfg.Server.Restore.MaxFiles, cfg.Warnings)
	}
	contents, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "server:\n  restore:\n    max_files: 20\n" {
		t.Fatalf("symlink target was modified: %q", contents)
	}
}

func TestLoadUnknownConfigurationKeysWarnAndIgnore(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	contents := "server:\n  port: 8123\n  made_up: true\n  database:\n    dsn: host=db.example.test dbname=usenexus\nmade_up_section:\n  value: ignored\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "app.yml"), []byte("server:\n  restore:\n    made_up: ignored\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("server:\n  made_up_secret: ignored\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	warnings := strings.Join(loaded.Warnings, "\n")
	for _, key := range []string{"server.made_up", "db.dsn", "made_up_section", "restore.made_up", "server.made_up_secret"} {
		if !strings.Contains(warnings, key) {
			t.Errorf("unknown key %q was not reported: %v", key, loaded.Warnings)
		}
	}
	if loaded.Server.Port != 8123 {
		t.Fatalf("unknown keys affected valid settings: port=%d", loaded.Server.Port)
	}
	if loaded.Server.Database.DSN != "" {
		t.Fatalf("unsupported database DSN config was accepted: %q", loaded.Server.Database.DSN)
	}
}

func TestUnknownConfigurationWarningsAcceptCanonicalSections(t *testing.T) {
	contents := []byte(`db:
  driver: sqlite
cache:
  type: memory
log:
  level: info
  access:
    type: apache
    file: access.log
  syslog:
    enabled: false
metrics:
  allow_unauthenticated: false
  prometheus:
    token: ""
  grafana:
    token: ""
  loki:
    enabled: false
    debug: false
    url: ""
    tenant: ""
    token:
      push: ""
      pull: ""
    username: ""
    password: ""
    environment: ""
notify:
  retention_days: 30
ssl:
  enabled: false
scheduler:
  timezone: UTC
auth:
  partial_session_ttl: 5m
  oidc:
    enabled: true
    providers:
      - name: example
        enabled: true
        client_id: client
web:
  csrf:
    enabled: true
`)
	var node yaml.Node
	if err := yaml.Unmarshal(contents, &node); err != nil {
		t.Fatal(err)
	}
	if warnings := unknownConfigurationWarnings(&node, "server.yml"); len(warnings) != 0 {
		t.Fatalf("canonical configuration sections produced unknown-key warnings: %v", warnings)
	}
}

func TestLoadInvalidDropInListenPortUsesLowerLayer(t *testing.T) {
	for _, invalidPort := range []string{"0", "[8080]"} {
		t.Run(invalidPort, func(t *testing.T) {
			t.Setenv("PORT", "")
			directory := t.TempDir()
			configPath := filepath.Join(directory, "server.yml")
			if err := os.WriteFile(configPath, []byte("server:\n  port: 8123\n"), 0600); err != nil {
				t.Fatal(err)
			}
			dropInDir := filepath.Join(directory, "server.d")
			if err := os.Mkdir(dropInDir, 0700); err != nil {
				t.Fatal(err)
			}
			dropInPath := filepath.Join(dropInDir, "local.yml")
			contents := "server:\n  port: " + invalidPort + "\n"
			if err := os.WriteFile(dropInPath, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Server.Port != 8123 {
				t.Fatalf("invalid higher-layer port replaced lower-layer value: got %d, want 8123", loaded.Server.Port)
			}
			warning := strings.Join(loaded.Warnings, "\n")
			if !strings.Contains(warning, dropInPath+":2 server.port") {
				t.Fatalf("invalid port warning does not identify file, line, and key: %v", loaded.Warnings)
			}
		})
	}
}

func TestLoadFlagPortOverrideShadowsInvalidDropIn(t *testing.T) {
	t.Setenv("PORT", "")
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "local.yml"), []byte("server:\n  port: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadWithOptions(configPath, LoadOptions{PortOverridden: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(loaded.Warnings, "\n"), "server.port") {
		t.Fatalf("shadowed file port produced a warning: %v", loaded.Warnings)
	}
}

func TestLoadEnvironmentPortOverrideShadowsInvalidDropIn(t *testing.T) {
	t.Setenv("PORT", "8124")
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "local.yml"), []byte("server:\n  port: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Port != 8124 {
		t.Fatalf("environment port did not override configuration: got %d, want 8124", loaded.Server.Port)
	}
	if strings.Contains(strings.Join(loaded.Warnings, "\n"), "server.port") {
		t.Fatalf("shadowed file port produced a warning: %v", loaded.Warnings)
	}
}

func TestLoadTypedInvalidDropInValueFallsThroughIndependently(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := "server:\n  restore:\n    max_files: 11\n    max_path_length: 1024\n  metrics:\n    auth:\n      tokens:\n        prometheus: lower\n        grafana: old\n"
	if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "maintenance.yml")
	contents := "server:\n  restore:\n    max_files: too-many\n    max_path_length: 2048\n  metrics:\n    auth:\n      tokens:\n        prometheus: [invalid]\n        grafana: new\n"
	if err := os.WriteFile(dropInPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Restore.MaxFiles != 11 || loaded.Server.Restore.MaxPathLength != 2048 {
		t.Fatalf("invalid value did not fall through independently: restore=%+v", loaded.Server.Restore)
	}
	if loaded.Server.Metrics.Auth.Tokens["prometheus"] != "lower" || loaded.Server.Metrics.Auth.Tokens["grafana"] != "new" {
		t.Fatalf("invalid map value did not fall through independently: tokens=%v", loaded.Server.Metrics.Auth.Tokens)
	}
	if !strings.Contains(strings.Join(loaded.Warnings, "\n"), dropInPath+":3 server.restore.max_files") {
		t.Fatalf("invalid value warning does not identify file, line, and key: %v", loaded.Warnings)
	}
	if !strings.Contains(strings.Join(loaded.Warnings, "\n"), dropInPath+":8 server.metrics.auth.tokens.prometheus") {
		t.Fatalf("invalid map value warning does not identify file, line, and key: %v", loaded.Warnings)
	}
}

func TestUnknownSecretConfigurationWarningsAllowDeclaredCredentials(t *testing.T) {
	contents := []byte(`server:
  token: operator-token
  security:
    encryption_key: enc:v1:key
    encryption_key_version: 1
  backup:
    encryption_password: enc:v1:password
  pages:
    contact:
      captcha_secret_key: enc:v1:captcha
  builds:
    egress_proxy_token: enc:v1:proxy
  auth:
    oidc:
      providers:
        - name: example
          client_secret: enc:v1:oidc
    ldap:
      providers:
        - name: directory
          bind_password: enc:v1:ldap
    saml:
      providers:
        - name: identity
          sp_private_key_pem: enc:v1:saml
  metrics:
    auth:
      tokens:
        prometheus: enc:v1:prometheus
        grafana: enc:v1:grafana
        loki: enc:v1:metrics-loki
  logs:
    remote:
      loki:
        auth:
          bearer_token: enc:v1:loki
          username: enc:v1:user
          password: enc:v1:password
  contact:
    general:
      webhooks:
        telegram: enc:v1:webhook
        telegram_secret: enc:v1:webhook-secret
data:
  cve:
    api_key: enc:v1:cve
db:
  password: enc:v1:database
  token: enc:v1:database-token
cache:
  password: enc:v1:cache
notify:
  email:
    smtp_password: enc:v1:smtp
metrics:
  prometheus:
    token: enc:v1:prometheus-root
  loki:
    token:
      push: enc:v1:loki-push
      pull: enc:v1:loki-pull
    username: enc:v1:loki-user
    password: enc:v1:loki-password
auth:
  oidc:
    providers:
      - name: example
        client_secret: enc:v1:oidc-root
ssl:
  letsencrypt:
    dns_credentials:
      DNS_API_TOKEN: enc:v1:dns
contact:
  admin:
    webhooks:
      discord_secret: enc:v1:contact
`)
	var node yaml.Node
	if err := yaml.Unmarshal(contents, &node); err != nil {
		t.Fatal(err)
	}
	if warnings := unknownSecretConfigurationWarnings(&node, "secrets.yml"); len(warnings) != 0 {
		t.Fatalf("declared secret fields produced unknown-key warnings: %v", warnings)
	}
}

func TestLoadDuplicateConfigKeyResetsOnlyThatKey(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  restore:\n    max_files: 10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	duplicate := "server:\n  restore:\n    max_files: 20\n    max_files: 30\n    max_path_length: 2048\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "maintenance.yml"), []byte(duplicate), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Restore.MaxFiles != Default().Server.Restore.MaxFiles || cfg.Server.Restore.MaxPathLength != 2048 {
		t.Fatalf("duplicate key did not reset only max_files: restore=%+v", cfg.Server.Restore)
	}
	if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "server.restore.max_files") {
		t.Fatalf("duplicate key warning omitted file/setting context: %v", cfg.Warnings)
	}
}

func TestLoadDuplicateBaseKeyResetsOnlyThatKey(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  restore:\n    max_files: 10\n    max_files: 20\n    max_path_length: 2048\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Restore.MaxFiles != Default().Server.Restore.MaxFiles || loaded.Server.Restore.MaxPathLength != 2048 {
		t.Fatalf("duplicate base key did not reset only max_files: restore=%+v", loaded.Server.Restore)
	}
	if !strings.Contains(strings.Join(loaded.Warnings, "\n"), "server.restore.max_files") {
		t.Fatalf("duplicate base-key warning omitted file/setting context: %v", loaded.Warnings)
	}
}
